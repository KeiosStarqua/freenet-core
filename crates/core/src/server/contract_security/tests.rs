//! Unit tests for the contract-origin security core. All time comes from a
//! fake clock advanced explicitly; all values are deterministic helpers.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use freenet_stdlib::client_api::{ClientRequest, ContractRequest, DelegateRequest, NodeQuery};
use freenet_stdlib::prelude::{
    CodeHash, ContractCode, ContractContainer, ContractInstanceId, ContractKey,
    ContractWasmAPIVersion, Delegate, DelegateCode, DelegateContainer, DelegateKey,
    DelegateWasmAPIVersion, Parameters, UpdateData, WrappedContract,
};
use tokio::time::Instant;

use super::*;

struct FakeClock {
    now: Instant,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            now: Instant::now(),
        }
    }

    fn now(&self) -> Instant {
        self.now
    }

    fn advance(&mut self, duration: Duration) {
        self.now += duration;
    }
}

fn profile() -> ProfileId {
    ProfileId::new("profile-test")
}

fn contract(n: u8) -> ContractInstanceId {
    ContractInstanceId::new([n; 32])
}

fn digest(n: u8) -> BundleDigest {
    BundleDigest::new([n; 32])
}

fn origin_for(app: u8, port: u16) -> ValidatedOrigin {
    ValidatedOrigin::for_contract(&contract(app), port)
}

fn principal_for(app: u8) -> Principal {
    Principal::new(
        profile(),
        contract(app),
        digest(1),
        origin_for(app, 8080),
        0,
    )
}

fn read_op(app: u8) -> Operation {
    Operation::Read(contract(app))
}

fn scope_self(app: u8, scope: Scope) -> ScopeSet {
    [ScopeGrant::new(
        scope,
        TargetId::from_contract(&contract(app)),
    )]
    .into_iter()
    .collect()
}

fn read_self_manifest(app: &ContractInstanceId) -> Manifest {
    Manifest::parse(
        br#"{"version":1,"requests":[{"op":"contract.read","target":"self"}]}"#,
        app,
    )
    .expect("valid manifest")
}

// ---------------------------------------------------------------------------
// Origin and target validation
// ---------------------------------------------------------------------------

#[test]
fn origin_parse_canonicalizes_and_rejects_noncanonical() {
    let parsed = ValidatedOrigin::parse("http://ABC.localhost:8080").unwrap();
    assert_eq!(parsed.host_label(), "abc.localhost");
    assert_eq!(parsed.port(), 8080);
    assert!(parsed.is_http());
    assert_eq!(parsed.canonical_form(), "http://abc.localhost:8080");

    assert_eq!(
        ValidatedOrigin::parse("http://example.com").unwrap().port(),
        80
    );
    assert_eq!(
        ValidatedOrigin::parse("https://example.com")
            .unwrap()
            .port(),
        443
    );

    for bad in [
        "",
        "null",
        "ftp://example.com",
        "HTTP://example.com",
        "http://user@example.com",
        "http://example.com/path",
        "http://example.com?query",
        "http://example.com#frag",
        "http://example.com.",
        "http://example.com:0",
        "http://example.com:99999",
        "http://-bad.example",
        "http://example%2ecom",
    ] {
        assert!(
            ValidatedOrigin::parse(bad).is_err(),
            "origin {bad:?} must be rejected"
        );
    }
}

#[test]
fn origin_matches_contract_host_and_port_exactly() {
    let app = contract(1);
    let origin = ValidatedOrigin::for_contract(&app, 9000);
    assert!(origin.matches_contract_host(&app));
    assert!(origin.matches_contract_origin(&app, 9000));
    assert!(!origin.matches_contract_origin(&app, 9001));
    assert!(!origin.matches_contract_host(&contract(2)));
}

#[test]
fn target_base58_validation_rejects_short_encodings() {
    let target = TargetId::from_contract(&contract(5));
    assert_eq!(TargetId::parse_base58(&target.encode()).unwrap(), target);
    assert!(TargetId::parse_base58("1").is_err());
    assert!(TargetId::parse_base58("").is_err());
    assert!(TargetId::parse_base58("*").is_err());
}

#[test]
fn denial_is_generic_externally_detailed_internally() {
    let denial = Denial::permission_denied("private target abc does not exist");
    assert_eq!(denial.external_message(), "permission denied");
    assert_eq!(denial.to_string(), "permission denied");
    assert!(denial.internal_detail().contains("private target"));
    assert_eq!(
        Denial::unsupported("raw node query").external_message(),
        "permission denied"
    );
}

// ---------------------------------------------------------------------------
// Manifest parsing and effective scopes
// ---------------------------------------------------------------------------

#[test]
fn manifest_parses_example_resolves_self_and_sanitizes_reason() {
    let app = contract(1);
    let other = contract(2);
    let json = format!(
        r#"{{
            "version": 1,
            "requests": [
                {{"op":"contract.read","target":"self"}},
                {{"op":"contract.subscribe","target":"self"}},
                {{"op":"contract.update","target":"{}"}},
                {{"op":"browser.microphone","reason":"Record a <voice> message & more"}}
            ]
        }}"#,
        other.encode()
    );
    let manifest = Manifest::parse(json.as_bytes(), &app).unwrap();
    assert_eq!(manifest.entries().len(), 4);
    let set = manifest.scope_set();
    assert!(set.contains(&ScopeGrant::new(
        Scope::ContractRead,
        TargetId::from_contract(&app)
    )));
    assert!(set.contains(&ScopeGrant::new(
        Scope::ContractSubscribe,
        TargetId::from_contract(&app)
    )));
    assert!(set.contains(&ScopeGrant::new(
        Scope::ContractUpdate,
        TargetId::from_contract(&other)
    )));
    let reason = manifest.entries()[3].reason.as_ref().unwrap();
    assert!(reason.contains("&lt;voice&gt;"), "{reason}");
    assert!(reason.contains("&amp;"), "{reason}");
}

#[test]
fn manifest_rejects_limits_duplicates_unknowns_and_wildcards() {
    let app = contract(1);

    let too_large = vec![b' '; MAX_MANIFEST_BYTES + 1];
    assert_eq!(
        Manifest::parse(&too_large, &app).unwrap_err(),
        ManifestError::TooLarge
    );

    let entries =
        vec![r#"{"op":"contract.read","target":"self"}"#; MAX_MANIFEST_ENTRIES + 1].join(",");
    let too_many = format!("{{\"version\":1,\"requests\":[{entries}]}}");
    assert_eq!(
        Manifest::parse(too_many.as_bytes(), &app).unwrap_err(),
        ManifestError::TooManyEntries
    );

    let dup_top = br#"{"version":1,"version":1,"requests":[]}"#;
    assert!(matches!(
        Manifest::parse(dup_top, &app).unwrap_err(),
        ManifestError::DuplicateKey(_)
    ));

    let dup_entry = br#"{"version":1,"requests":[{"op":"contract.read","op":"contract.read","target":"self"}]}"#;
    assert!(matches!(
        Manifest::parse(dup_entry, &app).unwrap_err(),
        ManifestError::DuplicateKey(_)
    ));

    let unknown_field = br#"{"version":1,"requests":[],"extra":true}"#;
    let err = Manifest::parse(unknown_field, &app).unwrap_err();
    assert!(err.to_string().contains("unknown field"), "{err}");

    assert_eq!(
        Manifest::parse(br#"{"version":2,"requests":[]}"#, &app).unwrap_err(),
        ManifestError::UnsupportedVersion(2)
    );
    assert_eq!(
        Manifest::parse(
            br#"{"version":1,"requests":[{"op":"contract.delete","target":"self"}]}"#,
            &app
        )
        .unwrap_err(),
        ManifestError::UnknownScope("contract.delete".into())
    );
    assert_eq!(
        Manifest::parse(
            br#"{"version":1,"requests":[{"op":"contract.read","target":"*"}]}"#,
            &app
        )
        .unwrap_err(),
        ManifestError::WildcardNotAllowed
    );
    assert!(matches!(
        Manifest::parse(
            br#"{"version":1,"requests":[{"op":"contract.read","target":"1"}]}"#,
            &app
        )
        .unwrap_err(),
        ManifestError::InvalidTarget(_)
    ));
    assert_eq!(
        Manifest::parse(
            br#"{"version":1,"requests":[{"op":"contract.read"}]}"#,
            &app
        )
        .unwrap_err(),
        ManifestError::MissingTarget("contract.read".into())
    );
    assert!(matches!(
        Manifest::parse(br#"{"version":1,"requests":[{"op":123}]}"#, &app).unwrap_err(),
        ManifestError::InvalidJson(_)
    ));
}

#[test]
fn manifest_absent_and_malformed_statuses() {
    let app = contract(1);
    assert_eq!(
        ParsedManifest::from_optional_bytes(None, &app),
        ParsedManifest::Absent
    );
    let malformed = ParsedManifest::from_optional_bytes(Some(b"{"), &app);
    assert!(matches!(malformed, ParsedManifest::Malformed(_)));
    assert!(malformed.manifest().is_none());
    assert_eq!(
        ParsedManifest::from_optional_bytes(Some(br#"{"version":1,"requests":[]}"#), &app),
        ParsedManifest::Valid(Manifest::public_only())
    );
}

#[test]
fn display_strings_escape_and_truncate() {
    let long = "a".repeat(MAX_REASON_CHARS + 20);
    let sanitized = sanitize_display(&long, MAX_REASON_CHARS);
    assert!(sanitized.ends_with("..."));
    assert!(sanitized.len() < long.len());
    let escaped = sanitize_display("<script>&\"'", 100);
    assert_eq!(escaped, "&lt;script&gt;&amp;&quot;&#39;");
}

#[test]
fn effective_scopes_intersects_all_four_sources() {
    let app = contract(1);
    let manifest = Manifest::parse(
        br#"{"version":1,"requests":[
            {"op":"contract.read","target":"self"},
            {"op":"contract.update","target":"self"}
        ]}"#,
        &app,
    )
    .unwrap();
    let read = ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(&app));
    let update = ScopeGrant::new(Scope::ContractUpdate, TargetId::from_contract(&app));
    let node_policy: ScopeSet = [read.clone()].into_iter().collect();
    let user_grants: ScopeSet = [read.clone(), update.clone()].into_iter().collect();
    let session_scopes: ScopeSet = [read.clone(), update.clone()].into_iter().collect();
    let effective = effective_scopes(&manifest, &node_policy, &user_grants, &session_scopes);
    assert!(effective.contains(&read));
    assert!(!effective.contains(&update));

    let empty_session = ScopeSet::new();
    assert!(effective_scopes(&manifest, &node_policy, &user_grants, &empty_session).is_empty());
}

// ---------------------------------------------------------------------------
// Operation classification
// ---------------------------------------------------------------------------

fn put_request(subscribe: bool) -> (ClientRequest<'static>, ContractInstanceId) {
    let code = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        Arc::new(ContractCode::from(vec![1u8, 2, 3])),
        vec![].into(),
    )));
    let id = *code.key().id();
    (
        ClientRequest::ContractOp(ContractRequest::Put {
            contract: code,
            state: vec![1u8].into(),
            related_contracts: Default::default(),
            subscribe,
            blocking_subscribe: false,
        }),
        id,
    )
}

#[test]
fn classifies_every_client_request_variant() {
    let app = contract(3);

    let get = ClientRequest::ContractOp(ContractRequest::Get {
        key: app,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    assert_eq!(
        classify_client_request(&get).unwrap(),
        vec![Operation::Read(app)]
    );

    let get_sub = ClientRequest::ContractOp(ContractRequest::Get {
        key: app,
        return_contract_code: true,
        subscribe: true,
        blocking_subscribe: false,
    });
    assert_eq!(
        classify_client_request(&get_sub).unwrap(),
        vec![Operation::Read(app), Operation::Subscribe(app)]
    );

    let sub = ClientRequest::ContractOp(ContractRequest::Subscribe {
        key: app,
        summary: None,
    });
    assert_eq!(
        classify_client_request(&sub).unwrap(),
        vec![Operation::Subscribe(app)]
    );

    let unsub = ClientRequest::ContractOp(ContractRequest::Unsubscribe { key: app });
    assert_eq!(
        classify_client_request(&unsub).unwrap(),
        vec![Operation::Subscribe(app)]
    );

    let key = ContractKey::from_id_and_code(contract(4), CodeHash::new([4; 32]));
    let update = ClientRequest::ContractOp(ContractRequest::Update {
        key,
        data: UpdateData::State(vec![1u8].into()),
    });
    assert_eq!(
        classify_client_request(&update).unwrap(),
        vec![Operation::Update(contract(4))]
    );

    let (put, put_id) = put_request(true);
    assert_eq!(
        classify_client_request(&put).unwrap(),
        vec![Operation::Update(put_id), Operation::Subscribe(put_id)]
    );

    let (put_plain, put_plain_id) = put_request(false);
    assert_eq!(
        classify_client_request(&put_plain).unwrap(),
        vec![Operation::Update(put_plain_id)]
    );

    let delegate_key = DelegateKey::new([9u8; 32], CodeHash::new([9u8; 32]));
    let app_msg = ClientRequest::DelegateOp(DelegateRequest::ApplicationMessages {
        key: delegate_key.clone(),
        params: vec![].into(),
        inbound: vec![],
    });
    let ops = classify_client_request(&app_msg).unwrap();
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        Operation::Invoke(delegate, _method) => {
            assert_eq!(*delegate, DelegateId::new([9u8; 32]));
        }
        Operation::Read(_)
        | Operation::Subscribe(_)
        | Operation::Update(_)
        | Operation::Storage(_, _)
        | Operation::ExternalGet(_) => panic!("expected invoke, got {:?}", ops[0]),
    }

    assert!(
        classify_client_request(&ClientRequest::DelegateOp(
            DelegateRequest::UnregisterDelegate(delegate_key.clone())
        ))
        .is_err()
    );

    let delegate_code = DelegateCode::from(vec![0u8, 1, 2, 3]);
    let delegate_params = Parameters::from(vec![]);
    let container = DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(Delegate::from((
        &delegate_code,
        &delegate_params,
    ))));
    let register = ClientRequest::DelegateOp(DelegateRequest::RegisterDelegate {
        delegate: container,
        cipher: [0u8; 32],
        nonce: [0u8; 24],
    });
    assert!(classify_client_request(&register).is_err());

    assert!(
        classify_client_request(&ClientRequest::Authenticate {
            token: "legacy".into()
        })
        .is_err()
    );
    assert!(
        classify_client_request(&ClientRequest::NodeQueries(NodeQuery::ConnectedPeers)).is_err()
    );
    assert!(
        classify_client_request(&ClientRequest::StreamChunk {
            stream_id: 1,
            index: 0,
            total: 1,
            data: Vec::new().into(),
        })
        .is_err()
    );

    assert!(
        classify_client_request(&ClientRequest::Close)
            .unwrap()
            .is_empty()
    );
    assert!(
        classify_client_request(&ClientRequest::Disconnect { cause: None })
            .unwrap()
            .is_empty()
    );
}

#[test]
fn batch_precheck_denies_all_before_any_side_effect() {
    let clock = FakeClock::new();
    let t0 = clock.now();
    let p = principal_for(1);
    let store = SessionStore::new();
    let session = store
        .establish_ready(p, scope_self(1, Scope::ContractRead), t0)
        .unwrap();
    let t1 = t0 + Duration::from_secs(60);
    let ops = vec![read_op(1), Operation::Update(contract(1))];
    let err = store.authorize_batch(session.id(), &ops, t1).unwrap_err();
    assert_eq!(err.reason(), &DenialReason::PermissionDenied);
    assert_eq!(
        store.get(session.id()).unwrap().last_activity(),
        t0,
        "failed batch must not refresh activity or grant anything"
    );
    let permits = store
        .authorize_batch(session.id(), &[read_op(1)], t1)
        .unwrap();
    assert_eq!(permits.len(), 1);
    assert_eq!(store.get(session.id()).unwrap().last_activity(), t1);
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

#[test]
fn ticket_is_base64url_single_use_and_bound() {
    let clock = FakeClock::new();
    let t0 = clock.now();
    let store = TicketStore::new();
    let p = principal_for(1);
    let scopes = scope_self(1, Scope::ContractRead);
    let issued = store
        .issue_with_bytes([7u8; 32], p.clone(), scopes.clone(), "ws-v1", t0)
        .unwrap();
    assert_eq!(issued.expose().len(), 43);
    assert!(
        issued
            .expose()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );

    let wrong_audience = store
        .consume(issued.expose(), &p, "ws-v2", t0 + Duration::from_secs(1))
        .unwrap_err();
    assert_eq!(wrong_audience, TicketError::Mismatch);

    let wrong_epoch = p.with_epoch(1);
    assert_eq!(
        store
            .consume(
                issued.expose(),
                &wrong_epoch,
                "ws-v1",
                t0 + Duration::from_secs(1)
            )
            .unwrap_err(),
        TicketError::Mismatch
    );

    let wrong_origin = Principal::new(profile(), contract(1), digest(1), origin_for(1, 9999), 0);
    assert_eq!(
        store
            .consume(
                issued.expose(),
                &wrong_origin,
                "ws-v1",
                t0 + Duration::from_secs(1)
            )
            .unwrap_err(),
        TicketError::Mismatch
    );

    let wrong_revision = Principal::new(profile(), contract(1), digest(9), origin_for(1, 8080), 0);
    assert_eq!(
        store
            .consume(
                issued.expose(),
                &wrong_revision,
                "ws-v1",
                t0 + Duration::from_secs(1)
            )
            .unwrap_err(),
        TicketError::Mismatch
    );

    // Failed checks above did not burn the ticket.
    let grant = store
        .consume(issued.expose(), &p, "ws-v1", t0 + Duration::from_secs(1))
        .unwrap();
    assert_eq!(grant.principal(), &p);
    assert_eq!(*grant.scopes(), scopes);

    assert_eq!(
        store
            .consume(issued.expose(), &p, "ws-v1", t0 + Duration::from_secs(2))
            .unwrap_err(),
        TicketError::Replayed
    );

    let expired = store
        .issue_with_bytes([8u8; 32], p.clone(), ScopeSet::new(), "ws-v1", t0)
        .unwrap();
    assert_eq!(
        store
            .consume(expired.expose(), &p, "ws-v1", t0 + TICKET_TTL)
            .unwrap_err(),
        TicketError::Expired
    );

    assert_eq!(
        store.consume("not-a-ticket", &p, "ws-v1", t0).unwrap_err(),
        TicketError::InvalidFormat
    );
}

#[test]
fn ticket_consumption_race_has_exactly_one_winner() {
    let t0 = Instant::now();
    let store = Arc::new(TicketStore::new());
    let p = principal_for(1);
    let scopes = scope_self(1, Scope::ContractRead);
    let issued = store
        .issue_with_bytes([9u8; 32], p.clone(), scopes, "ws-v1", t0)
        .unwrap();
    let ticket = issued.expose().to_string();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let successes = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        let p = p.clone();
        let ticket = ticket.clone();
        let barrier = Arc::clone(&barrier);
        let successes = Arc::clone(&successes);
        let failures = Arc::clone(&failures);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            match store.consume(&ticket, &p, "ws-v1", t0 + Duration::from_secs(1)) {
                Ok(_) => {
                    successes.fetch_add(1, Ordering::SeqCst);
                }
                Err(TicketError::Replayed) => {
                    failures.fetch_add(1, Ordering::SeqCst);
                }
                Err(other) => panic!("unexpected race failure: {other:?}"),
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(successes.load(Ordering::SeqCst), 1);
    assert_eq!(failures.load(Ordering::SeqCst), 7);
}

#[test]
fn ticket_store_is_bounded_and_revocation_invalidates() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let store = TicketStore::with_capacity(2);
    let p = principal_for(1);
    let first = store
        .issue_with_bytes([1u8; 32], p.clone(), ScopeSet::new(), "ws-v1", t0)
        .unwrap();
    clock.advance(Duration::from_secs(1));
    let second = store
        .issue_with_bytes([2u8; 32], p.clone(), ScopeSet::new(), "ws-v1", clock.now())
        .unwrap();
    clock.advance(Duration::from_secs(1));
    let third = store
        .issue_with_bytes([3u8; 32], p.clone(), ScopeSet::new(), "ws-v1", clock.now())
        .unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store
            .consume(first.expose(), &p, "ws-v1", clock.now())
            .unwrap_err(),
        TicketError::NotFound
    );
    assert!(
        store
            .consume(second.expose(), &p, "ws-v1", clock.now())
            .is_ok()
    );
    assert!(
        store
            .consume(third.expose(), &p, "ws-v1", clock.now())
            .is_ok()
    );

    let other_app = principal_for(2);
    let app1_ticket = store
        .issue_with_bytes([4u8; 32], p.clone(), ScopeSet::new(), "ws-v1", clock.now())
        .unwrap();
    let app2_ticket = store
        .issue_with_bytes(
            [5u8; 32],
            other_app.clone(),
            ScopeSet::new(),
            "ws-v1",
            clock.now(),
        )
        .unwrap();
    let revoked = store.revoke_app(p.profile(), p.app());
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        store
            .consume(app1_ticket.expose(), &p, "ws-v1", clock.now())
            .unwrap_err(),
        TicketError::NotFound
    );
    assert!(
        store
            .consume(app2_ticket.expose(), &other_app, "ws-v1", clock.now())
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

#[test]
fn session_absolute_and_idle_lifetimes() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let store = SessionStore::new();
    let p = principal_for(1);
    let scopes = scope_self(1, Scope::ContractRead);

    let idle_session = store
        .establish_ready(p.clone(), scopes.clone(), t0)
        .unwrap();
    assert_eq!(idle_session.state(), SessionState::Ready);
    clock.advance(SESSION_IDLE_TIMEOUT - Duration::from_secs(1));
    assert!(store.heartbeat(idle_session.id(), clock.now()).is_ok());
    clock.advance(Duration::from_secs(2));
    let err = store
        .authorize(idle_session.id(), &read_op(1), clock.now())
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::IdleTimeout);
    store.evict_expired(clock.now());
    assert!(store.get(idle_session.id()).is_none());

    let mut clock2 = FakeClock::new();
    let t0 = clock2.now();
    let active = store
        .establish_ready(p.clone(), scopes.clone(), t0)
        .unwrap();
    for minute in [4u64, 8, 12] {
        clock2.advance(Duration::from_secs(4 * 60));
        assert!(
            store
                .authorize(active.id(), &read_op(1), clock2.now())
                .is_ok()
        );
        assert!(minute > 0);
    }
    clock2.advance(Duration::from_secs(3 * 60));
    assert_eq!(clock2.now(), t0 + SESSION_ABSOLUTE_LIFETIME);
    let err = store
        .authorize(active.id(), &read_op(1), clock2.now())
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::Expired);
}

#[test]
fn session_await_auth_activation_and_close() {
    let t0 = Instant::now();
    let store = SessionStore::new();
    let p = principal_for(1);
    let session = store.create_await_auth(p.clone(), t0).unwrap();
    assert_eq!(session.state(), SessionState::AwaitAuth);
    let err = store.authorize(session.id(), &read_op(1), t0).unwrap_err();
    assert_eq!(err.reason(), &DenialReason::NotReady);

    let active = store
        .activate(session.id(), scope_self(1, Scope::ContractRead), t0)
        .unwrap();
    assert_eq!(active.state(), SessionState::Ready);
    assert!(store.authorize(active.id(), &read_op(1), t0).is_ok());

    let closed = store.close(active.id()).unwrap();
    assert_eq!(closed.state(), SessionState::Closed);
    assert!(store.get(active.id()).is_none());
    let err = store.authorize(active.id(), &read_op(1), t0).unwrap_err();
    assert_eq!(err.reason(), &DenialReason::Unauthenticated);
}

#[test]
fn session_caps_enforced_per_app_and_global() {
    let t0 = Instant::now();
    let store = SessionStore::new();
    let scopes = scope_self(1, Scope::ContractRead);
    let p = principal_for(1);
    let mut ids = Vec::new();
    for _ in 0..MAX_ACTIVE_SESSIONS_PER_APP {
        ids.push(
            store
                .establish_ready(p.clone(), scopes.clone(), t0)
                .unwrap()
                .id(),
        );
    }
    let err = store
        .establish_ready(p.clone(), scopes.clone(), t0)
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::Capacity);

    let store2 = SessionStore::new();
    for app in 1..=16u8 {
        let principal = principal_for(app);
        let app_scopes = scope_self(app, Scope::ContractRead);
        for _ in 0..MAX_ACTIVE_SESSIONS_PER_APP {
            store2
                .establish_ready(principal.clone(), app_scopes.clone(), t0)
                .unwrap();
        }
    }
    assert_eq!(store2.active_count(), MAX_ACTIVE_SESSIONS_GLOBAL);
    let extra = store2
        .establish_ready(principal_for(17), scope_self(17, Scope::ContractRead), t0)
        .unwrap_err();
    assert_eq!(extra.reason(), &DenialReason::Capacity);
}

#[test]
fn pending_upgrade_caps_cleanup_and_release() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let store = SessionStore::new();
    let app = contract(1);
    let mut reserved = Vec::new();
    for _ in 0..MAX_PENDING_UPGRADES_PER_APP {
        reserved.push(store.begin_pending_upgrade(profile(), app, t0).unwrap());
    }
    let err = store.begin_pending_upgrade(profile(), app, t0).unwrap_err();
    assert_eq!(err.reason(), &DenialReason::Capacity);
    assert!(store.finish_pending_upgrade(reserved[0]));
    assert!(store.begin_pending_upgrade(profile(), app, t0).is_ok());

    let store2 = SessionStore::new();
    for app_id in 1..=8u8 {
        for _ in 0..MAX_PENDING_UPGRADES_PER_APP {
            store2
                .begin_pending_upgrade(profile(), contract(app_id), t0)
                .unwrap();
        }
    }
    assert_eq!(store2.pending_count(), MAX_PENDING_UPGRADES_GLOBAL);
    let extra = store2
        .begin_pending_upgrade(profile(), contract(9), t0)
        .unwrap_err();
    assert_eq!(extra.reason(), &DenialReason::Capacity);

    clock.advance(PENDING_UPGRADE_TTL + Duration::from_secs(1));
    assert_eq!(
        store2.cleanup_pending(clock.now()).len(),
        MAX_PENDING_UPGRADES_GLOBAL
    );
    assert_eq!(store2.pending_count(), 0);
}

#[test]
fn session_revocation_by_app_profile_and_epoch() {
    let t0 = Instant::now();
    let store = SessionStore::new();
    let scopes = scope_self(1, Scope::ContractRead);
    let s1 = store
        .establish_ready(principal_for(1), scopes.clone(), t0)
        .unwrap();
    let s2 = store
        .establish_ready(principal_for(1), scopes.clone(), t0)
        .unwrap();
    let s3 = store
        .establish_ready(principal_for(2), scope_self(2, Scope::ContractRead), t0)
        .unwrap();

    let revoked = store.revoke_app(&profile(), &contract(1));
    assert_eq!(revoked.len(), 2);
    assert!(revoked.contains(&s1.id()));
    assert!(revoked.contains(&s2.id()));
    assert!(store.get(s1.id()).is_none());
    assert!(store.get(s3.id()).is_some());

    let stale = store.revoke_epoch_mismatch(&profile(), &contract(2), 1);
    assert_eq!(stale, vec![s3.id()]);
    assert!(store.get(s3.id()).is_none());

    let s4 = store
        .establish_ready(principal_for(3), scope_self(3, Scope::ContractRead), t0)
        .unwrap();
    let by_profile = store.revoke_profile(&profile());
    assert_eq!(by_profile, vec![s4.id()]);
}

#[test]
fn storage_namespace_must_be_app_owned() {
    let t0 = Instant::now();
    let store = SessionStore::new();
    let p = principal_for(1);
    let scopes = scope_self(1, Scope::StorageRead);
    let session = store.establish_ready(p.clone(), scopes, t0).unwrap();
    let owned = Namespace::for_app(p.profile(), p.app(), "notes").unwrap();
    assert!(
        store
            .authorize(
                session.id(),
                &Operation::Storage(StorageVerb::Read, owned),
                t0
            )
            .is_ok()
    );
    let foreign = Namespace::for_app(p.profile(), &contract(2), "notes").unwrap();
    let err = store
        .authorize(
            session.id(),
            &Operation::Storage(StorageVerb::Read, foreign),
            t0,
        )
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::PermissionDenied);
}

// ---------------------------------------------------------------------------
// Grants and revocation barrier
// ---------------------------------------------------------------------------

#[test]
fn grant_generation_expiry_and_denial() {
    let clock = FakeClock::new();
    let t0 = clock.now();
    let app = contract(1);
    let grant = ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(&app));
    let store = GrantStore::new();
    let resource = grant.canonical_resource();
    let first = store
        .remember_scope_grant(profile(), app, digest(1), &grant, t0, None)
        .unwrap();
    assert_eq!(first.generation, 1);
    assert!(
        store
            .check_record(
                &profile(),
                &app,
                digest(1),
                Scope::ContractRead,
                &resource,
                t0
            )
            .is_allowed()
    );
    let second = store
        .remember_scope_grant(profile(), app, digest(1), &grant, t0, None)
        .unwrap();
    assert_eq!(second.generation, 2);

    let denied = store
        .deny(
            profile(),
            app,
            digest(1),
            Scope::ContractRead,
            resource.as_str(),
            t0,
            None,
        )
        .unwrap();
    assert_eq!(denied.decision, GrantDecision::Deny);
    assert_eq!(
        store.check_record(
            &profile(),
            &app,
            digest(1),
            Scope::ContractRead,
            &resource,
            t0
        ),
        GrantCheck::Deny
    );

    let expiring = store
        .remember(
            profile(),
            app,
            digest(2),
            Scope::ContractRead,
            resource.as_str(),
            t0,
            Some(t0 + Duration::from_secs(10)),
        )
        .unwrap();
    assert_eq!(expiring.generation, 1);
    assert!(
        store
            .check_record(
                &profile(),
                &app,
                digest(2),
                Scope::ContractRead,
                &resource,
                t0
            )
            .is_allowed()
    );
    assert_eq!(
        store.check_record(
            &profile(),
            &app,
            digest(2),
            Scope::ContractRead,
            &resource,
            t0 + Duration::from_secs(10)
        ),
        GrantCheck::Expired
    );
    assert_eq!(store.cleanup_expired(t0 + Duration::from_secs(10)).len(), 1);
    assert_eq!(
        store.check_record(
            &profile(),
            &app,
            digest(2),
            Scope::ContractRead,
            &resource,
            t0
        ),
        GrantCheck::Missing
    );
}

#[test]
fn grant_revision_binding_and_epoch_increment() {
    let t0 = Instant::now();
    let app = contract(1);
    let store = GrantStore::new();
    let grant = ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(&app));
    store
        .remember_scope_grant(profile(), app, digest(1), &grant, t0, None)
        .unwrap();
    assert_eq!(store.user_grants(&profile(), &app, digest(1), t0).len(), 1);
    assert!(
        store
            .user_grants(&profile(), &app, digest(2), t0)
            .is_empty()
    );

    assert_eq!(store.epoch(&profile(), &app), 0);
    let rev = store.revoke_app(&profile(), &app);
    assert_eq!(rev.epoch, 1);
    assert_eq!(rev.affected_keys.len(), 1);
    assert_eq!(store.epoch(&profile(), &app), 1);
    assert!(store.is_empty());
    let rev2 = store.revoke_scope(&profile(), &app, Scope::ContractRead, None);
    assert_eq!(rev2.epoch, 2);
}

#[test]
fn grant_store_unavailable_denies_by_default() {
    let t0 = Instant::now();
    let app = contract(1);
    let store = GrantStore::unavailable();
    let grant = ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(&app));
    let resource = grant.canonical_resource();
    assert_eq!(
        store.check_record(
            &profile(),
            &app,
            digest(1),
            Scope::ContractRead,
            &resource,
            t0
        ),
        GrantCheck::StorageUnavailable
    );
    assert!(
        store
            .user_grants(&profile(), &app, digest(1), t0)
            .is_empty()
    );
    assert!(
        store
            .remember_scope_grant(profile(), app, digest(1), &grant, t0, None)
            .is_err()
    );
    assert!(
        !store
            .check_record(
                &profile(),
                &app,
                digest(1),
                Scope::ContractRead,
                &resource,
                t0
            )
            .is_allowed()
    );
}

#[test]
fn grant_store_bounded_evicts_oldest() {
    let t0 = Instant::now();
    let store = GrantStore::with_capacity(2);
    let app = contract(1);
    let grant = ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(&app));
    let resource = grant.canonical_resource();
    store
        .remember(
            profile(),
            app,
            digest(1),
            Scope::ContractRead,
            resource.as_str(),
            t0,
            None,
        )
        .unwrap();
    store
        .remember(
            profile(),
            app,
            digest(2),
            Scope::ContractRead,
            resource.as_str(),
            t0 + Duration::from_secs(1),
            None,
        )
        .unwrap();
    store
        .remember(
            profile(),
            app,
            digest(3),
            Scope::ContractRead,
            resource.as_str(),
            t0 + Duration::from_secs(2),
            None,
        )
        .unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.check_record(
            &profile(),
            &app,
            digest(1),
            Scope::ContractRead,
            &resource,
            t0
        ),
        GrantCheck::Missing
    );
}

#[test]
fn grant_check_intersects_manifest_policy_and_session() {
    let t0 = Instant::now();
    let app = contract(1);
    let p = principal_for(1);
    let manifest = Manifest::parse(
        br#"{"version":1,"requests":[
            {"op":"contract.read","target":"self"},
            {"op":"contract.update","target":"self"}
        ]}"#,
        &app,
    )
    .unwrap();
    let read = ScopeGrant::new(Scope::ContractRead, TargetId::from_contract(&app));
    let update = ScopeGrant::new(Scope::ContractUpdate, TargetId::from_contract(&app));
    let store = GrantStore::new();
    store
        .remember_scope_grant(profile(), app, digest(1), &read, t0, None)
        .unwrap();
    store
        .remember_scope_grant(profile(), app, digest(1), &update, t0, None)
        .unwrap();
    let node_policy: ScopeSet = [read.clone()].into_iter().collect();
    let session_scopes: ScopeSet = [read.clone(), update.clone()].into_iter().collect();
    assert!(store.check_grant(&p, &read, &manifest, &node_policy, &session_scopes, t0));
    assert!(!store.check_grant(&p, &update, &manifest, &node_policy, &session_scopes, t0));
}

#[test]
fn revocation_invalidates_sessions_and_tickets_under_barrier() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let core = SecurityCore::new();
    let p = principal_for(1);
    let scopes = scope_self(1, Scope::ContractRead);

    let issued = core
        .issue_ticket(p.clone(), scopes.clone(), "ws-v1", t0)
        .unwrap();
    let session = core
        .exchange_ticket(issued.expose(), &p, "ws-v1", t0)
        .unwrap();
    assert!(
        core.authorize(session.id(), &read_op(1), t0 + Duration::from_secs(1))
            .is_ok()
    );

    let second_ticket = core
        .issue_ticket(p.clone(), scopes.clone(), "ws-v1", t0)
        .unwrap();
    clock.advance(Duration::from_secs(2));
    let report = core.revoke_app(p.profile(), p.app());
    assert_eq!(report.epoch, 1);
    assert!(report.sessions.contains(&session.id()));
    assert!(!report.tickets.is_empty());

    let err = core
        .authorize(session.id(), &read_op(1), clock.now())
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::Unauthenticated);

    let err = core
        .exchange_ticket(second_ticket.expose(), &p, "ws-v1", clock.now())
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::TicketInvalid);

    // A ticket minted for a stale principal epoch cannot establish a session.
    let stale_ticket = core
        .issue_ticket(p.clone(), scopes.clone(), "ws-v1", clock.now())
        .unwrap();
    let err = core
        .exchange_ticket(stale_ticket.expose(), &p, "ws-v1", clock.now())
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::EpochMismatch);
}

#[test]
fn session_expiry_and_stale_epoch_checked_by_core() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let core = SecurityCore::new();
    let p = principal_for(1);
    let session = core
        .sessions
        .establish_ready(p.clone(), scope_self(1, Scope::ContractRead), t0)
        .unwrap();
    assert!(core.authorize(session.id(), &read_op(1), t0).is_ok());

    core.grants.bump_epoch(p.profile(), p.app());
    let err = core.authorize(session.id(), &read_op(1), t0).unwrap_err();
    assert_eq!(err.reason(), &DenialReason::EpochMismatch);

    clock.advance(SESSION_ABSOLUTE_LIFETIME);
    let fresh = principal_for(2);
    let fresh_session = core
        .sessions
        .establish_ready(fresh.clone(), scope_self(2, Scope::ContractRead), t0)
        .unwrap();
    let err = core
        .authorize(fresh_session.id(), &read_op(2), clock.now())
        .unwrap_err();
    assert_eq!(err.reason(), &DenialReason::Expired);
}

// ---------------------------------------------------------------------------
// Rate limiter
// ---------------------------------------------------------------------------

#[test]
fn command_limiter_burst_refill_and_saturation() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let limiter = RateLimiter::new();
    let session = SessionId::from_raw(1);

    for _ in 0..60 {
        assert!(limiter.check_command(session, t0).is_ok());
    }
    let rejection = limiter.check_command(session, t0).unwrap_err();
    let meta = rejection.metadata();
    assert_eq!(meta.status, TOO_MANY_REQUESTS_STATUS);
    assert_eq!(meta.status, 429);
    assert!(meta.retry_after_secs >= 1);

    clock.advance(Duration::from_secs(1));
    for _ in 0..30 {
        assert!(limiter.check_command(session, clock.now()).is_ok());
    }
    assert!(limiter.check_command(session, clock.now()).is_err());

    // Long idle refills only up to burst (60), never more.
    clock.advance(Duration::from_secs(60));
    for _ in 0..60 {
        assert!(limiter.check_command(session, clock.now()).is_ok());
    }
    assert!(limiter.check_command(session, clock.now()).is_err());
}

#[test]
fn command_limiter_bounded_and_idle_evicted() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let limiter = RateLimiter::with_capacities(2, 2);
    let a = SessionId::from_raw(1);
    let b = SessionId::from_raw(2);
    let c = SessionId::from_raw(3);
    limiter.check_command(a, t0).unwrap();
    limiter.check_command(b, t0).unwrap();
    assert_eq!(limiter.bucket_count(), 2);
    limiter
        .check_command(c, t0 + Duration::from_secs(1))
        .unwrap();
    assert_eq!(limiter.bucket_count(), 2);

    clock.advance(COMMAND_BUCKET_IDLE_TTL + Duration::from_secs(1));
    assert_eq!(limiter.evict_idle(clock.now()), 2);
    assert_eq!(limiter.bucket_count(), 0);
}

#[test]
fn cold_key_limiter_per_profile_window_and_bounds() {
    let mut clock = FakeClock::new();
    let t0 = clock.now();
    let limiter = RateLimiter::with_capacities(4, 2);
    let p1 = ProfileId::new("p1");
    let p2 = ProfileId::new("p2");
    let p3 = ProfileId::new("p3");

    for _ in 0..NEW_COLD_KEYS_PER_MINUTE {
        assert!(limiter.check_new_cold_key(&p1, t0).is_ok());
    }
    let rejection = limiter.check_new_cold_key(&p1, t0).unwrap_err();
    assert_eq!(rejection.metadata().status, 429);
    assert_eq!(rejection.retry_after_secs(), 60);
    assert!(limiter.check_new_cold_key(&p2, t0).is_ok());

    clock.advance(COLD_KEY_WINDOW);
    assert!(limiter.check_new_cold_key(&p1, clock.now()).is_ok());

    // Bounded cardinality evicts the oldest profile entry without rejecting
    // the newcomer.
    assert_eq!(limiter.cold_profile_count(), 2);
    assert!(
        limiter
            .check_new_cold_key(&p3, clock.now() + Duration::from_secs(1))
            .is_ok()
    );
    assert_eq!(limiter.cold_profile_count(), 2);

    // Idle profile entries are evicted.
    clock.advance(COLD_KEY_PROFILE_IDLE_TTL + Duration::from_secs(1));
    assert_eq!(limiter.evict_idle(clock.now()), 2);
    assert_eq!(limiter.cold_profile_count(), 0);
}
