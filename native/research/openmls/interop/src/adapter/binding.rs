//! The two synthetic primary devices are pinned out of band by the supervisor.
//! Revalidate both signature contexts independently on every worker start.
use super::*;
use ml_dsa::{KeyInit, MlDsa65, Signature, VerifyingKey};
use mls_rs_core::{
    extension::ExtensionList,
    identity::{CredentialType as Type, IdentityProvider, MemberValidationContext},
    time::MlsTime,
};
use sha2::{Digest, Sha256};

const VK: usize = 1952;
const SIG: usize = 3309;
const BODY: usize = 184 + 2 * VK;
const DEVICE: usize = BODY + SIG;
const NOW: u64 = 1050; // Same synthetic clock as the C++ issuer.

#[derive(Clone, Debug)]
pub(super) struct Pins {
    pub(super) members: [SigningIdentity; 2],
    devices: [[u8; 32]; 2],
}

#[derive(Debug)]
pub(super) struct Denied;
impl mls_rs_core::error::IntoAnyError for Denied {}

fn require(ok: bool) -> Result<(), Denied> {
    if ok {
        Ok(())
    } else {
        Err(Denied)
    }
}

fn verify(vk: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Denied> {
    let key = VerifyingKey::<MlDsa65>::new_from_slice(vk).map_err(|_| Denied)?;
    let sig = Signature::<MlDsa65>::try_from(signature).map_err(|_| Denied)?;
    require(key.verify_with_context(message, context, &sig))
}

fn tagged(label: &[u8], key: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(label)
        .chain_update(key)
        .finalize()
        .into()
}

fn check(root: &[u8], wire: &[u8], leaf: &[u8], role: u8, now: u64) -> Result<[u8; 32], Denied> {
    // This fixture accepts exactly SLML1 over a primary-genesis SLCR1. Fixed
    // lengths are checked before any slice. No generic identity migration.
    require(root.len() == VK && leaf.len() == VK && wire.len() == 14 + DEVICE + VK + SIG)?;
    require(
        &wire[..5] == b"SLML1" && wire[5] == role && wire[6..10] == (DEVICE as u32).to_be_bytes(),
    )?;
    let d = &wire[10..10 + DEVICE];
    let binding = &wire[10 + DEVICE..];
    require(binding[..4] == (VK as u32).to_be_bytes() && &binding[4..4 + VK] == leaf)?;
    require(&d[..6] == b"SLCR1\x01" && d[134..136] == [0, 0] && d[152..184] == [0; 32])?;
    let issued = u64::from_be_bytes(d[136..144].try_into().unwrap());
    let expires = u64::from_be_bytes(d[144..152].try_into().unwrap());
    require(
        issued > 0
            && issued <= now
            && now <= expires
            && expires > issued
            && expires - issued <= 365 * 86400,
    )?;
    let signing = &d[184 + VK..BODY];
    require(&d[184..184 + VK] == root && signing != root && signing != leaf && root != leaf)?;
    let account = tagged(b"sealed.v2.account-root-id.v1:", root);
    let device = tagged(b"sealed.v2.device-id.v1:", signing);
    require(d[6..38] == account && d[38..70] == device && d[102..134] == device)?;
    verify(
        root,
        &d[..BODY],
        b"sealed.v2.client.device-credential.v1",
        &d[BODY..],
    )?;
    let mut msg = vec![role];
    msg.extend_from_slice(&account);
    msg.extend_from_slice(&device);
    msg.extend_from_slice(&binding[..4 + VK]);
    verify(
        signing,
        &msg,
        b"sealed.v2.mls-leaf-binding.v1",
        &binding[4 + VK..],
    )?;
    Ok(device)
}

impl Pins {
    pub(super) fn new(p: &[Vec<u8>]) -> Result<Self, Denied> {
        let [admin_root, peer_root, admin, ak, peer, pk] = p else {
            return Err(Denied);
        };
        require(admin_root != peer_root && ak != pk)?;
        let devices = [
            check(admin_root, admin, ak, 1, NOW)?,
            check(peer_root, peer, pk, 0, NOW)?,
        ];
        require(devices[0] != devices[1])?;
        let identity = |wire: &Vec<u8>, key: &Vec<u8>| {
            SigningIdentity::new(
                RsCredential::new(wire.clone()).into_credential(),
                key.clone().into(),
            )
        };
        Ok(Self {
            members: [identity(admin, ak), identity(peer, pk)],
            devices,
        })
    }

    fn slot(&self, id: &SigningIdentity) -> Result<usize, Denied> {
        self.members
            .iter()
            .position(|enrolled| enrolled == id)
            .ok_or(Denied)
    }

    pub(super) fn roster<C: MlsConfig>(&self, g: &Group<C>) -> Result<(), Denied> {
        require(
            g.cipher_suite() == RS && g.group_id() == super::GID && g.current_member_index() == 1,
        )?;
        require(g.current_member_signing_identity().map_err(|_| Denied)? == &self.members[1])?;
        let roster = g.roster();
        require(roster.members_iter().count() == 2)?;
        for (i, expected) in self.members.iter().enumerate() {
            let m = roster.member_with_index(i as u32).map_err(|_| Denied)?;
            require(&m.signing_identity == expected)?;
        }
        Ok(())
    }
}

impl IdentityProvider for Pins {
    type Error = Denied;
    fn validate_member(
        &self,
        id: &SigningIdentity,
        _: Option<MlsTime>,
        _: MemberValidationContext<'_>,
    ) -> Result<(), Denied> {
        self.slot(id).map(|_| ())
    }
    fn validate_external_sender(
        &self,
        _: &SigningIdentity,
        _: Option<MlsTime>,
        _: Option<&ExtensionList>,
    ) -> Result<(), Denied> {
        Err(Denied)
    }
    fn identity(&self, id: &SigningIdentity, _: &ExtensionList) -> Result<Vec<u8>, Denied> {
        Ok(self.devices[self.slot(id)?].to_vec())
    }
    fn valid_successor(
        &self,
        prev: &SigningIdentity,
        next: &SigningIdentity,
        _: &ExtensionList,
    ) -> Result<bool, Denied> {
        Ok(self.slot(prev)? == self.slot(next)?)
    }
    fn supported_types(&self) -> Vec<Type> {
        vec![Type::BASIC]
    }
}

// Negative controls use the actual signed enrollment, without generating
// another authorizing key or modifying the on-disk state.
pub(super) fn controls(p: &[Vec<u8>]) {
    let pins = Pins::new(p).unwrap();
    for index in 0..6 {
        let mut other = p.to_vec();
        other[index][0] ^= 1;
        assert!(Pins::new(&other).is_err());
    }
    for index in [2, 4] {
        for offset in [5, 10 + BODY, p[index].len() - 1] {
            let mut other = p.to_vec();
            other[index][offset] ^= 1;
            assert!(Pins::new(&other).is_err());
        }
        let mut extra = p.to_vec();
        extra[index].push(0);
        assert!(Pins::new(&extra).is_err());
    }
    for now in [999, 87401] {
        assert!(check(&p[0], &p[2], &p[3], 1, now).is_err());
    }
    let mut swap = pins.members[1].clone();
    swap.signature_key = pins.members[0].signature_key.clone();
    assert!(pins.slot(&swap).is_err());
    assert!(!pins
        .valid_successor(
            &pins.members[0],
            &pins.members[1],
            &ExtensionList::default()
        )
        .unwrap());
    assert!(pins
        .validate_external_sender(&pins.members[0], None, None)
        .is_err());
}
