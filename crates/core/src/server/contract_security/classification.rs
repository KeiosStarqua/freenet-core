//! Operation classification for browser `ClientRequest` values.
//!
//! Every actual variant of `ClientRequest`, `ContractRequest` and
//! `DelegateRequest` is mapped here. Anything that is not a typed operation a
//! contract may perform is denied (fail closed), including mixed batches whose
//! members are checked before the first side effect.

use freenet_stdlib::client_api::{ClientRequest, ContractRequest, DelegateRequest};
use freenet_stdlib::prelude::{DelegateKey, InboundDelegateMsg};
use sha2::{Digest, Sha256};

use super::types::{DelegateId, Denial, MethodId, Operation};

/// Convert a browser `ClientRequest` into the typed operations it performs.
///
/// `Disconnect` and `Close` are connection lifecycle controls with no backend
/// operation and classify to an empty batch. `Authenticate` is handled by the
/// session bootstrap envelope before classification and is rejected here so it
/// can never be dispatched as a command. `NodeQueries` and stream chunks fail
/// closed.
pub fn classify_client_request(req: &ClientRequest<'_>) -> Result<Vec<Operation>, Denial> {
    match req {
        ClientRequest::ContractOp(op) => classify_contract_request(op),
        ClientRequest::DelegateOp(op) => classify_delegate_request(op),
        ClientRequest::Disconnect { .. } | ClientRequest::Close => Ok(Vec::new()),
        ClientRequest::Authenticate { .. } => Err(Denial::unsupported(
            "authenticate is a protocol control frame, not a command",
        )),
        ClientRequest::NodeQueries(_) => Err(Denial::unsupported(
            "node queries are not available to a contract",
        )),
        ClientRequest::StreamChunk { .. } => Err(Denial::unsupported(
            "stream chunks must be reassembled before classification",
        )),
        _ => Err(Denial::unsupported("unsupported client request variant")),
    }
}

fn classify_contract_request(op: &ContractRequest<'_>) -> Result<Vec<Operation>, Denial> {
    match op {
        ContractRequest::Put {
            contract,
            subscribe,
            ..
        } => {
            let target = *contract.key().id();
            let mut ops = vec![Operation::Update(target)];
            if *subscribe {
                ops.push(Operation::Subscribe(target));
            }
            Ok(ops)
        }
        ContractRequest::Update { key, .. } => Ok(vec![Operation::Update(*key.id())]),
        ContractRequest::Get { key, subscribe, .. } => {
            let mut ops = vec![Operation::Read(*key)];
            if *subscribe {
                ops.push(Operation::Subscribe(*key));
            }
            Ok(ops)
        }
        ContractRequest::Subscribe { key, .. } => Ok(vec![Operation::Subscribe(*key)]),
        // Unsubscribing only affects the sender's own existing subscription;
        // it requires the same scope as subscribing rather than widening it.
        ContractRequest::Unsubscribe { key } => Ok(vec![Operation::Subscribe(*key)]),
        _ => Err(Denial::unsupported("unsupported contract request variant")),
    }
}

fn classify_delegate_request(op: &DelegateRequest<'_>) -> Result<Vec<Operation>, Denial> {
    match op {
        DelegateRequest::ApplicationMessages { key, inbound, .. } => {
            let delegate = DelegateId::from_key(key)?;
            let method = method_id_for_inbound(key, inbound);
            Ok(vec![Operation::Invoke(delegate, method)])
        }
        DelegateRequest::RegisterDelegate { .. } => Err(Denial::unsupported(
            "delegate registration is a trusted control-plane action",
        )),
        DelegateRequest::UnregisterDelegate(_) => Err(Denial::unsupported(
            "delegate unregistration is a trusted control-plane action",
        )),
        _ => Err(Denial::unsupported("unsupported delegate request variant")),
    }
}

fn method_id_for_inbound(key: &DelegateKey, inbound: &[InboundDelegateMsg<'_>]) -> MethodId {
    let mut hasher = Sha256::new();
    hasher.update(b"delegate.invoke\0");
    hasher.update(key.bytes());
    for msg in inbound {
        match msg {
            InboundDelegateMsg::ApplicationMessage(msg) => {
                hasher.update([0u8]);
                hasher.update((msg.payload.len() as u64).to_be_bytes());
                hasher.update(&msg.payload);
            }
            InboundDelegateMsg::UserResponse(_) => hasher.update([1u8]),
            InboundDelegateMsg::GetContractResponse(_) => hasher.update([2u8]),
            InboundDelegateMsg::PutContractResponse(_) => hasher.update([3u8]),
            InboundDelegateMsg::UpdateContractResponse(_) => hasher.update([4u8]),
            InboundDelegateMsg::SubscribeContractResponse(_) => hasher.update([5u8]),
            InboundDelegateMsg::ContractNotification(_) => hasher.update([6u8]),
            InboundDelegateMsg::DelegateMessage(_) => hasher.update([7u8]),
            InboundDelegateMsg::UnsubscribeContractResponse(_) => hasher.update([8u8]),
            InboundDelegateMsg::WakeupFired { tag } => {
                hasher.update([9u8]);
                hasher.update((tag.len() as u64).to_be_bytes());
                hasher.update(tag);
            }
            InboundDelegateMsg::Lifecycle(_) => hasher.update([10u8]),
            _ => hasher.update([0xffu8]),
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    MethodId::new(digest)
}
