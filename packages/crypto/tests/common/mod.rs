//! A stand-in for the operations' module, for the tests of the transaction envelope.
//!
//! `TestOp` implements `OperationBody` by reading each body the way `tools/idref` does and keeping
//! its raw bytes. It judges only what the bodies' tables of `docs/spec/operations.md` say a decoder
//! judges, in the same order, so the envelope's tests run on every operation before the real
//! operation types are wired in. It is test code and is not shipped.

#![allow(dead_code)]

use core::fmt;

use heartwood_crypto::errors::UnexpectedEnd;
use heartwood_crypto::transactions::codec::{
    BodyContext, BodyError, OperationBody, Refusal, TypeClass,
};
use heartwood_crypto::transactions::read_authorization;
use heartwood_crypto::utils::bytes::{Reader, Writer};
use heartwood_primitives::KeyId;
use heartwood_primitives::SchemeId;

pub const REGISTRY: [(u32, u16, &str); 13] = [
    (0, 0, "GENESIS_ISSUE"),
    (1, 1, "SECOND_KEY_REGISTER"),
    (1, 2, "VALIDATOR_REGISTER"),
    (1, 6, "TRANSFER"),
    (1, 7, "VALIDATOR_RESIGN"),
    (2, 0, "BURN"),
    (2, 2, "VOTE"),
    (2, 3, "KEY_ROTATE"),
    (2, 4, "VALIDATOR_UPDATE"),
    (2, 5, "MULTISIG_REGISTER"),
    (4, 0, "NAME_REGISTER"),
    (4, 1, "NAME_CLAIM"),
    (4, 2, "SHARE_DECLARE"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code(pub &'static str);

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Refusal for Code {
    fn code(&self) -> &'static str {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOp {
    pub group: u32,
    pub ty: u16,
    pub name: &'static str,
    pub body: Vec<u8>,
    pub signatures: usize,
}

type Res<T> = Result<T, BodyError<Code>>;

fn no<T>(code: &'static str) -> Res<T> {
    Err(BodyError::Refused(Code(code)))
}

fn end(e: UnexpectedEnd) -> BodyError<Code> {
    BodyError::Truncated(e)
}

const ZERO32: [u8; 32] = [0; 32];

fn asset(r: &mut Reader<'_>) -> Res<()> {
    if r.array::<32>().map_err(end)? != ZERO32 {
        return no("asset_not_accepted");
    }
    Ok(())
}

fn name(r: &mut Reader<'_>) -> Res<Vec<u8>> {
    let n = r.u8().map_err(end)?;
    if !(1..=20).contains(&n) {
        return no("bad_name");
    }
    let bytes = r.bytes(usize::from(n)).map_err(end)?;
    if bytes.iter().any(|b| !b.is_ascii_lowercase()) {
        return no("bad_name");
    }
    Ok(bytes.to_vec())
}

fn public_key(r: &mut Reader<'_>) -> Res<Vec<u8>> {
    if r.u8().map_err(end)? != 2 {
        return no("bad_scheme");
    }
    if r.u16_le().map_err(end)? != 1952 {
        return no("bad_key_length");
    }
    let key = r.bytes(1952).map_err(end)?;
    if key.get(32..).is_none_or(|t1| t1.iter().all(|&b| b == 0)) {
        return no("key_t1_zero");
    }
    Ok(key.to_vec())
}

fn proof(r: &mut Reader<'_>) -> Res<()> {
    if r.u16_le().map_err(end)? != 3309 {
        return no("bad_signature_length");
    }
    r.bytes(3309).map_err(end)?;
    Ok(())
}

fn role(r: &mut Reader<'_>, expected: u8) -> Res<()> {
    match r.u8().map_err(end)? {
        4 => no("retired_role"),
        5..=u8::MAX => no("unknown_role"),
        x if x != expected => no("role_mismatch"),
        _ => Ok(()),
    }
}

fn scan(group: u32, ty: u16, r: &mut Reader<'_>, ctx: &BodyContext) -> Res<usize> {
    let mut signatures = 0;
    match (group, ty) {
        (1, 6) => {
            asset(r)?;
            let n = r.u16_le().map_err(end)?;
            if !(1..=256).contains(&n) {
                return no("count_out_of_range");
            }
            let mut total = ctx.fee;
            let mut overflow = false;
            for _ in 0..n {
                let amount = u128::from_le_bytes(r.array().map_err(end)?);
                if amount == 0 {
                    return no("amount_zero");
                }
                r.array::<32>().map_err(end)?;
                match total.checked_add(amount) {
                    Some(t) => total = t,
                    None => overflow = true,
                }
            }
            if overflow {
                return no("amount_overflow");
            }
        }
        (2, 0) => {
            asset(r)?;
            if u128::from_le_bytes(r.array().map_err(end)?) == 0 {
                return no("amount_zero");
            }
        }
        (0, 0) => {
            asset(r)?;
            let n = r.u32_le().map_err(end)?;
            let limit = (ctx.max_transaction_bytes.saturating_sub(101)) / 48;
            if n < 1 || usize::try_from(n).map_or(true, |n| n > limit) {
                return no("count_out_of_range");
            }
            let mut previous: Option<[u8; 32]> = None;
            for _ in 0..n {
                let recipient = r.array::<32>().map_err(end)?;
                if previous.is_some_and(|p| recipient <= p) {
                    return no("not_increasing");
                }
                previous = Some(recipient);
                if u128::from_le_bytes(r.array().map_err(end)?) == 0 {
                    return no("amount_zero");
                }
            }
        }
        (4, 0) => {
            name(r)?;
        }
        (1, 1) => {
            public_key(r)?;
            proof(r)?;
            signatures = 1;
        }
        (1, 2) => {
            let n = r.u8().map_err(end)?;
            if n > 20 {
                return no("bad_name");
            }
            let bytes = r.bytes(usize::from(n)).map_err(end)?;
            if bytes.iter().any(|b| !b.is_ascii_lowercase()) {
                return no("bad_name");
            }
            for expected in [2, 3] {
                role(r, expected)?;
                public_key(r)?;
                proof(r)?;
            }
            signatures = 2;
        }
        (2, 2) => {
            let n = r.u8().map_err(end)?;
            let start = r.offset() - 1;
            if n != 0 {
                if !(ctx.votes.min_entries..=ctx.votes.max_entries).contains(&usize::from(n)) {
                    return no("count_out_of_range");
                }
                let mut previous: Option<Vec<u8>> = None;
                let mut total: u32 = 0;
                for _ in 0..n {
                    let who = name(r)?;
                    let bp = r.u16_le().map_err(end)?;
                    if !(1..=ctx.votes.max_basis_points).contains(&bp) {
                        return no("vote_share_range");
                    }
                    if previous.as_ref().is_some_and(|p| who <= *p) {
                        return no("not_increasing");
                    }
                    previous = Some(who);
                    total += u32::from(bp);
                }
                if r.offset() - start > ctx.votes.max_content_bytes {
                    return no("vote_too_large");
                }
                if total != 10_000 {
                    return no("vote_sum");
                }
            }
        }
        (2, 3) => {
            if r.u8().map_err(end)? > 1 {
                return no("bad_flag");
            }
            public_key(r)?;
            proof(r)?;
            signatures = 1;
        }
        (2, 4) => {
            match r.u8().map_err(end)? {
                4 => return no("retired_role"),
                5..=u8::MAX => return no("unknown_role"),
                0 | 1 => return no("role_mismatch"),
                _ => {}
            }
            public_key(r)?;
            proof(r)?;
            signatures = 1;
        }
        (2, 5) => {
            let threshold = r.u8().map_err(end)?;
            let count = r.u8().map_err(end)?;
            if !(2..=usize::from(ctx.max_witness_entries)).contains(&usize::from(count)) {
                return no("count_out_of_range");
            }
            if threshold < 1 || threshold > count {
                return no("threshold_range");
            }
            let mut ids = Vec::new();
            for _ in 0..count {
                let key = public_key(r)?;
                let id = KeyId::of(SchemeId::MlDsa65, &key);
                if ids.contains(&id) {
                    return no("duplicate_member");
                }
                ids.push(id);
            }
        }
        (4, 1) => {
            name(r)?;
            r.array::<32>().map_err(end)?;
            r.u64_le().map_err(end)?;
            r.u32_le().map_err(end)?;
            let entries = read_authorization(r, ctx.max_witness_entries).map_err(|e| match e {
                heartwood_crypto::transactions::AuthorizationError::Entry(
                    heartwood_crypto::transactions::codec::EntryError::Truncated(t),
                ) => BodyError::Truncated(t),
                other => BodyError::Refused(Code(other.code())),
            })?;
            signatures = entries.len();
        }
        (4, 2) => {
            if r.u16_le().map_err(end)? > 10_000 {
                return no("share_range");
            }
            let days = r.u8().map_err(end)?;
            if days != 1 && days != 7 {
                return no("bad_flag");
            }
            r.array::<32>().map_err(end)?;
        }
        (1, 7) => {
            if r.u8().map_err(end)? > 2 {
                return no("bad_flag");
            }
        }
        _ => return no("unknown_type"),
    }
    Ok(signatures)
}

impl OperationBody for TestOp {
    type Error = Code;

    fn classify(group: u32, ty: u16) -> TypeClass {
        if REGISTRY.iter().any(|&(g, t, _)| (g, t) == (group, ty)) {
            TypeClass::Registered
        } else if (group, ty) == (0, 1) || (group == 3 && ty <= 12) || group >= 5 {
            TypeClass::Reserved
        } else {
            TypeClass::Unknown
        }
    }

    fn decode_body(
        group: u32,
        ty: u16,
        reader: &mut Reader<'_>,
        context: &BodyContext,
    ) -> Result<TestOp, BodyError<Code>> {
        let rest = reader.rest();
        let start = reader.offset();
        let signatures = scan(group, ty, reader, context)?;
        let used = reader.offset() - start;
        let name = REGISTRY
            .iter()
            .find(|&&(g, t, _)| (g, t) == (group, ty))
            .map_or("", |&(_, _, n)| n);
        Ok(TestOp {
            group,
            ty,
            name,
            body: rest.get(..used).unwrap_or_default().to_vec(),
            signatures,
        })
    }

    fn encode_body(&self, out: &mut Writer) -> Result<(), Code> {
        out.bytes(&self.body);
        Ok(())
    }

    fn type_pair(&self) -> (u32, u16) {
        (self.group, self.ty)
    }

    fn type_name(&self) -> &'static str {
        self.name
    }

    fn signatures_in_body(&self) -> usize {
        self.signatures
    }
}
