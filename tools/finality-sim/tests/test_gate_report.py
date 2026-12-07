"""The gate report reads campaign records and applies the published tolerances."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

import gate_report


def row(name, **kw):
    base = dict(configuration=name, runs=100000, measured=1000, mean=88.0, median=88.0, p99=100, p999=101,
                minimum=71, maximum=100, never_fraction=0.0, seconds=1.0)
    base.update(kw)
    return base


def full_rows(with_byzantine):
    rows = {name: dict(row(name), seed=1, file='x.json') for name in gate_report.EXPECTED}
    rows['online'].update(mean=81.2, p99=97, p999=102)
    rows['offline17'].update(maximum=106)
    rows['offline18'].update(mean=None, median=None, p99=None, p999=None, minimum=None, maximum=None, never_fraction=1.0)
    if with_byzantine:
        for k in range(1, 17):
            rows[f'byzantine_f{k}'] = byz(f'byzantine_f{k}', k)
        rows['byzantine_f18'] = byz('byzantine_f18', 18)
        rows['byzantine_f19'] = byz('byzantine_f19', 19, schedules_with_conflict=2900, min_guilty=19, max_guilty=19)
        rows['byzantine_f26'] = byz('byzantine_f26', 26, schedules_with_conflict=4500, min_guilty=19, max_guilty=26)
        rows['byzantine_tie'] = byz('byzantine_tie', -1, padded_ties=1500, pad_blocks=10**6, schedules_by_forkers={})
        rows['byzantine_mixed'] = byz('byzantine_mixed', 0, schedules_by_forkers={str(k): 6250 for k in range(1, 17)})
    return rows


def byz(name, f, **kw):
    base = dict(configuration=name, runs=100000, forkers=f, bound=18, accountable_needed=19, i1_violations=0,
                schedules_with_conflict=0, min_guilty=None, max_guilty=None, max_finalized=1000, forks=100000,
                releases=100000, tie=0, presign_checks=10, presign_refusals=0, double_forgers=5, private_blocks=50,
                byz_blocks=70, seed=20261019, reach=158, file='y.json')
    base.update(kw)
    return base


def evaluate(rows):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        status = gate_report.evaluate(rows)
    return status, out.getvalue()


class GateReport(unittest.TestCase):
    def test_without_a_byzantine_record_the_gate_is_partial_with_status_3(self):
        status, text = evaluate(full_rows(False))
        self.assertEqual(status, 3)
        self.assertIn('NOT MET byzantine_f1: no record', text)
        self.assertIn('COVERED ELSEWHERE set changes at the gate - model M2', text)
        self.assertIn('COVERED ELSEWHERE restarts with record loss - model M3', text)
        self.assertIn('GATE SIM: PARTIAL', text)
        self.assertIn('on the 13 implemented configurations', text)

    def test_with_a_byzantine_record_and_every_figure_met_the_status_is_0(self):
        status, text = evaluate(full_rows(True))
        self.assertEqual(status, 0)
        self.assertIn('GATE SIM: PASS', text)

    def test_the_rows_of_the_run_set_without_a_row_for_each_number_of_forkers_stay_partial(self):
        rows = full_rows(True)
        del rows['byzantine_f2']
        status, text = evaluate(rows)
        self.assertEqual(status, 3)
        self.assertIn('byzantine_f2 have no row of their own', text)

    def test_a_conflict_inside_the_bound_is_not_met(self):
        rows = full_rows(True)
        rows['byzantine_f12'].update(schedules_with_conflict=1, min_guilty=19, max_guilty=19)
        status, text = evaluate(rows)
        self.assertEqual(status, 1)
        self.assertIn('NOT MET byzantine_f12', text)

    def test_a_beyond_bound_conflict_with_too_few_accountable_is_not_met(self):
        rows = full_rows(True)
        rows['byzantine_f19'].update(min_guilty=18)
        self.assertEqual(evaluate(rows)[0], 1)

    def test_a_beyond_bound_row_without_any_conflict_is_not_met_because_the_check_would_be_vacuous(self):
        rows = full_rows(True)
        rows['byzantine_f26'].update(schedules_with_conflict=0, min_guilty=None, max_guilty=None)
        self.assertEqual(evaluate(rows)[0], 1)

    def test_the_tie_row_needs_at_least_one_padded_tie(self):
        rows = full_rows(True)
        rows['byzantine_tie'].update(padded_ties=0)
        status, text = evaluate(rows)
        self.assertEqual(status, 1)
        self.assertIn('NOT MET byzantine_tie', text)

    def test_without_the_tie_row_the_gate_is_partial(self):
        rows = full_rows(True)
        del rows['byzantine_tie']
        self.assertEqual(evaluate(rows)[0], 3)

    def test_a_row_run_on_the_second_host_is_judged_like_the_others(self):
        rows = full_rows(True)
        rows['byzantine_f5'].update(schedules_with_conflict=1, min_guilty=19, max_guilty=19)
        status, text = evaluate(rows)
        self.assertEqual(status, 1)
        self.assertIn('NOT MET byzantine_f5', text)

    def test_every_bounded_row_must_have_attacked(self):
        for k in list(range(1, 17)) + [18]:
            rows = full_rows(True)
            rows[f'byzantine_f{k}'].update(releases=0)
            self.assertEqual(evaluate(rows)[0], 1, k)

    def test_a_record_whose_forkers_value_does_not_match_its_name_is_not_met(self):
        rows = full_rows(True)
        rows['byzantine_f7'].update(forkers=26)
        status, text = evaluate(rows)
        self.assertEqual(status, 1)
        self.assertIn('NOT MET byzantine_f7', text)

    def test_a_record_from_another_seed_or_reach_is_not_met(self):
        for name in ('byzantine_f5', 'byzantine_f18', 'byzantine_mixed', 'byzantine_tie', 'byzantine_f19', 'byzantine_f26'):
            for field, value in (('seed', 7), ('reach', 211), ('reach', None)):
                rows = full_rows(True)
                rows[name][field] = value
                self.assertEqual(evaluate(rows)[0], 1, (name, field, value))

    def test_load_keeps_the_reach_of_the_report(self):
        with tempfile.TemporaryDirectory() as d:
            report = dict(seed=5, reach=158, results=[row('online')])
            with open(os.path.join(d, 'a.json'), 'w') as f:
                json.dump(report, f)
            r = gate_report.load(d)['online']
            self.assertEqual((r['seed'], r['reach']), (5, 158))

    def test_a_row_that_never_attacked_is_not_met(self):
        rows = full_rows(True)
        rows['byzantine_f8'].update(releases=0)
        self.assertEqual(evaluate(rows)[0], 1)

    def test_a_missed_figure_gives_status_1_even_without_the_byzantine_record(self):
        rows = full_rows(False)
        rows['online']['mean'] = 90.0
        status, text = evaluate(rows)
        self.assertEqual(status, 1)
        self.assertIn('GATE SIM: NOT MET', text)

    def test_a_missing_record_gives_status_2(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, 'a.json'), 'w') as f:
                json.dump(dict(seed=1, results=[row('online')]), f)
            old = sys.argv
            sys.argv = ['gate_report.py', d]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(gate_report.main(), 2)
            finally:
                sys.argv = old

    def test_tolerance_is_three_percent_of_the_published_value(self):
        self.assertTrue(gate_report.within(81.1*1.029, 81.1))
        self.assertFalse(gate_report.within(81.1*1.031, 81.1))
        self.assertTrue(gate_report.within(99, 97))
        self.assertFalse(gate_report.within(100, 97))

    def test_records_under_the_run_count_are_ignored_and_missing_rows_reported(self):
        with tempfile.TemporaryDirectory() as d:
            report = dict(seed=1, results=[row('online'), row('offline5', runs=300)])
            with open(os.path.join(d, 'a.json'), 'w') as f:
                json.dump(report, f)
            rows = gate_report.load(d)
            self.assertEqual(set(rows), {'online'})


if __name__ == '__main__':
    unittest.main()
