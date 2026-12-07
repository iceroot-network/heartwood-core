"""Small specification examples independent of the vector corpus."""
import hashlib
import struct
import unittest

from finality_sim import rounds, codec, evidence, sets, recovery
from finality_sim.tally import Tally


PARAMS = dict(seats=53, reach=158, round_slots=53, election_check_rounds=24,
              jail_election_checks=8, withheld_rounds=128,
              stall_alert_rounds=4, stall_pause_rounds=24)


def fields(height=100, mhpf=40, mhp=20):
    f = {name: ('00'*32 if size==32 else 0) for name,size in codec.LAYOUT}
    f.update(height=height,mhpf=mhpf,mhp=mhp,set_hash='00'*32)
    return f


def object_bytes(a,b):
    headers=sorted((a,b),key=lambda raw:evidence.order(evidence.header(raw)))
    return b'\x01'+b''.join(struct.pack('<H',len(raw))+raw+b'\x00'*3312 for raw in headers)


class RoundExamples(unittest.TestCase):
    def test_fresh_network(self):
        self.assertEqual(rounds.slot_round(0,0,0,53),(0,0))
        self.assertEqual(rounds.slot_round(52,0,0,53),(0,52))
        self.assertEqual(rounds.slot_round(53,0,0,53),(1,0))

    def test_activation_continues_height_rounds(self):
        self.assertEqual(rounds.block_round(53,0,53,54,1000),1)
        self.assertEqual(rounds.block_round(54,1000,53,54,1000),2)
        self.assertEqual(rounds.block_round(55,1106,53,54,1000),4)

    def test_attestation_and_missed_rounds(self):
        self.assertTrue(rounds.replay('attestation_valid',dict(attested_round=1,current_round=2))['valid'])
        self.assertFalse(rounds.replay('attestation_valid',dict(attested_round=1,current_round=3))['valid'])
        self.assertEqual(rounds.replay('opens_round',dict(n=53,a1_height=1,a1_slot=0,
                         parent_round=1,chain=[[2,159],[3,160]])),dict(opens=[1,0]))

    def test_overflow(self):
        with self.assertRaises(OverflowError):rounds.slot_round(53,0,2**32-1,53)


class HeaderExamples(unittest.TestCase):
    def test_layout(self):
        f=fields();raw=codec.encode(f)
        self.assertEqual(len(raw),249)
        self.assertEqual(raw[209:217],struct.pack('<II',40,20))
        self.assertEqual(codec.decode(raw),f)
        self.assertEqual(len(codec.encode(f,False)),217)

    def test_domains(self):
        tag=b'heartwood/block-id/v1';raw=codec.encode(fields())
        self.assertEqual(codec.th(tag.decode(),raw),hashlib.sha256(bytes([len(tag)])+tag+raw).digest())
        self.assertNotEqual(codec.th('heartwood/evidence/v1',raw),codec.th(tag.decode(),raw))

    def test_set_order_and_zero_sequence(self):
        seats=[('02'*32,'04'*32),('01'*32,'03'*32)]
        self.assertEqual(codec.set_hash(1,'00'*32,0,seats),codec.set_hash(1,'00'*32,0,seats[::-1]))
        i=dict(chain_id=1,genesis_hash='00'*32,steps=[dict(phase='shadow',gated_sequence=9,seats=seats),
               dict(phase='enforced',gated_sequence=0,seats=seats)])
        result=codec.replay('set_hash_trace',i)
        self.assertEqual(result['sequences'],[0,0])
        self.assertEqual(result['hashes'][0],result['hashes'][1])

    def test_zero_and_decode(self):
        self.assertTrue(codec.fields_zero(0,0,None))
        self.assertFalse(codec.fields_zero(0,1,None))
        for raw in (b'',b'\x02'+b'\0'*248,b'\x01'+b'\0'*249):
            with self.assertRaises(ValueError):codec.decode(raw)


class EvidenceExamples(unittest.TestCase):
    def test_worked_contradictions(self):
        a=codec.encode(fields())
        for h,m,p,kind in [(90,80,20,'DoubleForge'),(110,100,20,None),
                           (110,60,20,'OverlappingVotes'),(110,100,19,'PrevotedDecreased')]:
            b=codec.encode(fields(h,m,p))
            self.assertEqual(evidence.contradicting(evidence.header(a),evidence.header(b)),kind)

    def test_canonical_object_and_opaque_witness(self):
        a=codec.encode(fields());f=fields();f['payload_root']='01'*32
        b=codec.encode(f);raw=object_bytes(a,b)
        self.assertEqual(len(raw),7127)
        self.assertEqual(evidence.structure(evidence.evidence(raw),100),'DoubleForge')
        with self.assertRaises(ValueError):evidence.evidence(raw+b'\0')
        with self.assertRaises(ValueError):evidence.evidence(object_bytes(a,a))
        with self.assertRaises(ValueError):evidence.evidence(raw,217)

    def test_worked_signing_decisions(self):
        record=dict(height=100,mhpf=50,mhp=40,block_id='00'*32)
        for h,mhp,decision in [(100,40,'skip'),(101,40,'sign'),(101,41,'sign'),(101,39,'skip')]:
            out=evidence.replay('forge_decision',dict(height=h,view_mhp=mhp,own_latest=90,record=record))
            self.assertEqual(out['decision'],decision)
            if decision=='sign':self.assertEqual(out['detail'],[100,mhp])


class SetExamples(unittest.TestCase):
    def test_worked_election(self):
        seated=list(range(50))+[55,56,57]
        self.assertEqual(sets.election(seated,list(range(60)),list(range(60)),[]),[57,50])
        self.assertEqual(sets.election(seated,list(range(60)),list(range(1,60)),[0]),[0,50])
        self.assertIsNone(sets.election([0,1],[0,1],[1],[0]))

    def test_ineligible_seated_leave_first(self):
        seated=list(range(50))+[55,56,57]
        everyone=list(range(60))
        self.assertEqual(sets.election(seated,everyone,[v for v in everyone if v!=1],[]),[1,50])
        self.assertEqual(sets.election(seated,everyone,[v for v in everyone if v not in (3,7)],[]),[7,50])
        self.assertEqual(sets.election(seated,everyone,[v for v in everyone if v not in (10,20)],[10]),[10,50])
        self.assertEqual(sets.election(seated,everyone,[v for v in everyone if v not in (30,20)],[30]),[30,50])
        self.assertEqual(sets.election(seated,everyone,everyone,[]),[57,50])
        self.assertIsNone(sets.election(list(range(53)),list(range(53)),[v for v in range(53) if v!=4],[]))
        self.assertEqual(sets.election(list(range(52))+[99],everyone,everyone,[]),[99,52])

    def test_jailed_seated_validator_leaves_before_any_other_that_is_not_eligible(self):
        seated=list(range(50))+[55,56,57]
        everyone=list(range(60))
        without=lambda *bad:[v for v in everyone if v not in bad]
        self.assertEqual(sets.election(seated,everyone,without(3,57),[3]),[3,50])
        self.assertEqual(sets.election(seated,everyone,without(3,57),[57]),[57,50])
        self.assertEqual(sets.election(seated,everyone,without(3,20,57),[3,20]),[20,50])
        self.assertEqual(sets.election(seated,everyone,without(3,20,30),[3,20]),[20,50])
        self.assertEqual(sets.election(seated,everyone,without(3,7),[]),[7,50])
        # a jailed validator with nobody to enter: nothing is recorded, and nobody else leaves
        self.assertIsNone(sets.election(list(range(53)),list(range(53)),[v for v in range(53) if v not in (4,9)],[4]))
        self.assertIsNone(sets.election(list(range(53)),list(range(54)),[v for v in range(53) if v!=4],[4]))

    def test_penalty_and_pause_boundaries(self):
        self.assertEqual(sets.penalty(30,PARAMS),(240,158))
        self.assertEqual(sets.penalty(23,PARAMS),(216,151))
        for r,level in [(3,'ok'),(4,'stalled'),(23,'stalled'),(24,'paused')]:
            self.assertEqual(sets.replay('stall_level',dict(params=PARAMS,rounds_since_progress=r)),dict(level=level))
        for kind,valid in [('evidence',True),('validator_resignation',True),('htlc_claim',True),('transfer',False)]:
            self.assertEqual(sets.replay('pause_filter',dict(params=PARAMS,rounds_since_progress=24,kinds=[kind])),dict(valid=valid))

    def test_world_first_finality(self):
        result=sets.world(dict(params=PARAMS,initial_ranking=list(range(53)),rounds=[{},{}]))
        self.assertEqual(result['rounds'],[[0,53,0,0],[1,106,35,0]])
        self.assertTrue(result['one_seat'])
        self.assertEqual(result['log'],[])

    def test_empty_round_defers_check(self):
        p=dict(PARAMS,seats=4,reach=11,round_slots=4,election_check_rounds=1)
        result=sets.world(dict(params=p,initial_ranking=[0,1,2,3,4],rounds=[dict(offline=[0,1,2,3],ranking=[4,0,1,2,3]),{}]))
        self.assertEqual(result['rounds'][0],[0,0,0,0])
        self.assertEqual(result['log'][0],['election',1,1,3,4])


class RecoveryExamples(unittest.TestCase):
    def test_shape(self):
        vs=[n.to_bytes(32,'big').hex() for n in range(53)]
        self.assertTrue(recovery.shape(vs,'00'*32))
        self.assertFalse(recovery.shape(vs[::-1]))
        self.assertFalse(recovery.shape(vs[:-1]+[vs[0]]))
        self.assertFalse(recovery.shape(vs,'00'))

    def test_overtaken_record_precedes_other_checks(self):
        i=dict(anchor_height=10,parent_finalized=11,parent_sequence=5,set_id=4,anchor_is_ancestor=False)
        self.assertEqual(recovery.replay('application_decision',i),dict(decision='void'))
        i['parent_finalized']=10
        self.assertEqual(recovery.replay('application_decision',i),dict(decision='reject'))
        i.update(set_id=6,anchor_is_ancestor=True)
        self.assertEqual(recovery.replay('application_decision',i),dict(decision='apply'))

    def test_due_and_confirmation(self):
        self.assertEqual(recovery.replay('due_records',dict(records=[[4,2],[2,1]],applied=[[2,1]],block_round=4)),dict(due=[[4,2]]))
        self.assertEqual(recovery.replay('confirm_record',dict(own_latest=90,tip=100,expected_mhp=40,operator_height=110,operator_mhp=39)),dict(height=110,mhp=40))

    def test_anchor_preserves_tip_and_clears_votes(self):
        i=dict(anchor_height=10,old_finalized=10,old_tip=20,new_members=[1,2,3,4],members=[0,1,2,3],params=dict(PARAMS,seats=4,reach=11))
        out=recovery.replay('reanchor',i)
        t=Tally(4,11,10,[1,2,3,4]);t.tip=20
        self.assertEqual(out,dict(result='ok',tip=20,expected=10,finalized=10,digest=t.digest()))
        i['anchor_height']=21
        self.assertEqual(recovery.replay('reanchor',i),dict(result='refused'))


if __name__=='__main__':
    unittest.main()
