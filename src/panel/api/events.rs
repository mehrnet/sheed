//! Live metrics and event WebSocket/poll endpoints.

use super::*;

pub(super) fn can_view_live_metrics(principal: &Principal) -> bool {
    principal.can("nodes.read") || principal.can("system.read")
}

pub(super) async fn live_metrics(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    headers: HeaderMap,
) -> Result<Json<LiveSnapshot>, ApiFailure> {
    let principal = authenticate(&state, &headers, &meta).await?;
    if !can_view_live_metrics(&principal) {
        journal_security(
            &state,
            Some(&principal.username),
            "Permission denied",
            "denied",
            Some("forbidden"),
            Some("bearer"),
            &meta,
            json!({ "path": &meta.path, "required": ["nodes.read", "system.read"] }),
        )
        .await;
        return Err(ApiFailure::forbidden(
            "live metrics requires nodes.read or system.read",
        ));
    }
    Ok(Json(state.live.snapshot()))
}

#[derive(Debug, serde::Deserialize)]
pub(super) struct LiveQuery {
    ticket: String,
}

pub(super) async fn live_metrics_socket(
    State(state): State<ApiState>,
    Query(query): Query<LiveQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiFailure> {
    if !state.events.authorize_live_metrics(&query.ticket) {
        return Err(ApiFailure::unauthorized());
    }
    Ok(ws.on_upgrade(move |socket| live_metrics_loop(state, socket)))
}

async fn live_metrics_loop(state: ApiState, mut socket: WebSocket) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let snapshot = state.live.snapshot();
                let Ok(text) = serde_json::to_string(&snapshot) else {
                    break;
                };
                if socket.send(WsMessage::Text(text.into())).await.is_err() {
                    break;
                }
            }
            message = socket.recv() => match message {
                Some(Ok(WsMessage::Close(_))) | None => break,
                Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

#[derive(Debug, serde::Deserialize)]
pub(super) struct EventQuery {
    ticket: String,
    #[serde(default)]
    since: u64,
}

pub(super) async fn events_socket(
    State(state): State<ApiState>,
    Query(query): Query<EventQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiFailure> {
    if !state.events.authorize(&query.ticket) {
        return Err(ApiFailure::unauthorized());
    }
    let cursor = query.since;
    Ok(ws.on_upgrade(move |socket| events_loop(state, socket, cursor)))
}

async fn events_loop(state: ApiState, mut socket: WebSocket, cursor: u64) {
    let mut receiver = state.events.subscribe();
    for event in state.events.after(cursor) {
        if send_event(&mut socket, &event).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            incoming = receiver.recv() => match incoming {
                Ok(event) => {
                    if send_event(&mut socket, &event).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let resync = ApiEvent {
                        id: state.events.cursor(),
                        kind: "resync".into(),
                        action: None,
                        at: now_secs(),
                    };
                    if send_event(&mut socket, &resync).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            message = socket.recv() => match message {
                Some(Ok(WsMessage::Close(_))) | None => break,
                Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

async fn send_event(socket: &mut WebSocket, event: &ApiEvent) -> Result<(), ()> {
    let text = serde_json::to_string(event).map_err(|_| ())?;
    socket
        .send(WsMessage::Text(text.into()))
        .await
        .map_err(|_| ())
}

#[derive(Debug, serde::Serialize)]
pub(super) struct EventBatch {
    events: Vec<ApiEvent>,
    cursor: u64,
}

pub(super) async fn events_poll(
    State(state): State<ApiState>,
    Query(query): Query<EventQuery>,
) -> Result<Json<EventBatch>, ApiFailure> {
    if !state.events.authorize(&query.ticket) {
        return Err(ApiFailure::unauthorized());
    }
    let events = state
        .events
        .wait_after(query.since, Duration::from_secs(25))
        .await;
    let cursor = events.last().map(|event| event.id).unwrap_or(query.since);
    Ok(Json(EventBatch { events, cursor }))
}
