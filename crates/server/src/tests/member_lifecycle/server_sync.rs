use super::*;
use crate::server_sync::*;
use sirinvpn_protocol::{
    ServerNameRequest, ServerShareRequest, ServerSyncKeyRequest, ServerSyncSnapshot,
};

async fn snapshot(state: &AppState, caller: &DeviceRecord) -> ServerSyncSnapshot {
    snapshot_handler(State(state.clone()), Extension(identity(caller)))
        .await
        .unwrap()
        .0
        .payload
}

async fn publish(state: &AppState, caller: &DeviceRecord, sync_key: &str) -> Result<(), ApiError> {
    let request = ServerSyncKeyRequest {
        sync_key: sync_key.into(),
    };
    key_handler(
        State(state.clone()),
        Extension(identity(caller)),
        Json(request),
    )
    .await
    .map(|_| ())
}

async fn rename(state: &AppState, caller: &DeviceRecord, name: &str) -> Result<(), ApiError> {
    let request = ServerNameRequest { name: name.into() };
    name_handler(
        State(state.clone()),
        Extension(identity(caller)),
        Json(request),
    )
    .await
    .map(|_| ())
}

async fn share(
    state: &AppState,
    caller: &DeviceRecord,
    recipient: DeviceId,
    sealed: String,
    expires_in: u64,
) -> Result<(), ApiError> {
    let request = ServerShareRequest {
        recipient,
        sealed,
        expires_at_unix: unix_time() + expires_in,
    };
    share_handler(
        State(state.clone()),
        Extension(identity(caller)),
        Json(request),
    )
    .await
    .map(|_| ())
}

fn status<T>(result: Result<T, ApiError>) -> StatusCode {
    result.err().unwrap().status
}

#[tokio::test]
async fn shares_reach_only_the_named_device_of_the_same_person() {
    let (_directory, state) = fixture();
    let before = state.authorization.as_ref().unwrap().read().await.clone();
    let (owner, first, second, other) = (
        &before.devices[0],
        &before.devices[2],
        &before.devices[3],
        &before.devices[4],
    );
    assert_eq!(first.member_id, second.member_id);
    // A device without a published key cannot be written to yet.
    assert_eq!(
        status(share(&state, first, second.id, "c2VhbGVk".into(), 600).await),
        StatusCode::FORBIDDEN
    );
    for device in [owner, first, second, other] {
        publish(&state, device, &device.wireguard_public_key)
            .await
            .unwrap();
    }
    for bad in ["", "AAAA", "not base64"] {
        assert_eq!(
            status(publish(&state, first, bad).await),
            StatusCode::BAD_REQUEST
        );
    }
    let listed: Vec<_> = snapshot(&state, first)
        .await
        .devices
        .iter()
        .map(|device| device.device_id)
        .collect();
    assert_eq!(listed, [first.id, second.id]);
    // Even the Owner cannot write to another person's device.
    for (sender, recipient) in [(first, first), (first, other), (owner, first)] {
        assert_eq!(
            status(share(&state, sender, recipient.id, "c2VhbGVk".into(), 600).await),
            StatusCode::FORBIDDEN
        );
    }
    for (sealed, expires_in) in [
        (String::new(), 600),
        ("not base64!".into(), 600),
        ("A".repeat(16 * 1024 + 4), 600),
        ("c2VhbGVk".into(), 0),
        ("c2VhbGVk".into(), 30 * 24 * 60 * 60),
    ] {
        assert_eq!(
            status(share(&state, first, second.id, sealed, expires_in).await),
            StatusCode::BAD_REQUEST
        );
    }
    share(&state, first, second.id, "c2VhbGVk".into(), 600)
        .await
        .unwrap();
    for stranger in [owner, first, other] {
        assert!(snapshot(&state, stranger).await.shares.is_empty());
    }
    let received = snapshot(&state, second).await.shares;
    assert_eq!(received.len(), 1);
    // Someone else's delete succeeds without removing it.
    let remove = |caller: &DeviceRecord| {
        delete_share_handler(
            State(state.clone()),
            Extension(identity(caller)),
            AxumPath(received[0].id.to_string()),
        )
    };
    assert!(remove(first).await.is_ok());
    assert_eq!(snapshot(&state, second).await.shares, received);
    assert!(remove(second).await.is_ok());
    assert!(snapshot(&state, second).await.shares.is_empty());

    // A new key cannot open what was sealed to the old one.
    share(&state, first, second.id, "c2VhbGVk".into(), 600)
        .await
        .unwrap();
    publish(&state, second, &other.wireguard_public_key)
        .await
        .unwrap();
    assert!(snapshot(&state, second).await.shares.is_empty());

    // Removing a device removes its key and suspension closes the mailbox.
    let authorization = state.authorization.as_ref().unwrap();
    authorization
        .write()
        .await
        .devices
        .retain(|device| device.id != second.id);
    assert_eq!(snapshot(&state, first).await.devices.len(), 1);
    authorization.write().await.members[2].suspended = true;
    assert_eq!(
        status(publish(&state, first, &first.wireguard_public_key).await),
        StatusCode::FORBIDDEN
    );
    // Nothing here is an authorization change.
    assert!(!crate::authorization_transaction::needs_recovery(
        &state.recovery
    ));
    assert_eq!(
        load_authorization(&state.paths.authorization).unwrap(),
        before
    );
}

#[tokio::test]
async fn one_person_cannot_fill_the_mailbox() {
    let (_directory, state) = fixture();
    let before = state.authorization.as_ref().unwrap().read().await.clone();
    let owner = &before.devices[0];
    let mut second = before.devices[1].clone();
    second.member_id = owner.member_id;
    state.authorization.as_ref().unwrap().write().await.devices[1] = second.clone();
    publish(&state, &second, &second.wireguard_public_key)
        .await
        .unwrap();
    for _ in 0..16 {
        share(&state, owner, second.id, "c2VhbGVk".into(), 600)
            .await
            .unwrap();
    }
    assert_eq!(
        status(share(&state, owner, second.id, "c2VhbGVk".into(), 600).await),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn managers_set_the_name_every_device_reads() {
    let (_directory, state) = fixture();
    let before = state.authorization.as_ref().unwrap().read().await.clone();
    let member = &before.devices[2];
    let initial = snapshot(&state, member).await;
    assert_eq!(
        (initial.server_name, initial.installed_name.as_str()),
        (None, "Lifecycle")
    );
    assert_eq!(
        status(rename(&state, member, "Mine").await),
        StatusCode::FORBIDDEN
    );
    for bad in ["", "bad\nname", "a\u{202e}b"] {
        assert_eq!(
            status(rename(&state, &before.devices[0], bad).await),
            StatusCode::BAD_REQUEST
        );
    }
    for (caller, name) in [(0, "İstanbul"), (1, "Hollanda")] {
        rename(&state, &before.devices[caller], name).await.unwrap();
        assert_eq!(
            snapshot(&state, member).await.server_name.as_deref(),
            Some(name)
        );
    }
}
