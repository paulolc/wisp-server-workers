use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use futures_util::lock::Mutex;
use regex::Regex;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use wisp_mux::{
	packet::{CloseReason, ConnectPacket, StreamType},
	stream::MuxStream,
	ws::TransportWrite,
	ServerMux, WispError,
};
use worker::{
	console_log, console_warn, event, wasm_bindgen_futures::spawn_local,
	worker_sys::web_sys::WebSocket, Context, Date, Env, Error, Headers, Request, Response,
	ResponseBody,
	Result, Socket, WebSocketPair,
};
use ws_wrapper::WebSocketWrapper;
mod ws_wrapper;

fn to_worker(val: WispError) -> Error {
	Error::RustError(val.to_string())
}

async fn stream_handler(
	packet: ConnectPacket,
	stream: MuxStream<impl TransportWrite>,
) -> Result<()> {
	match packet.stream_type {
		StreamType::Tcp => {
			let mut socket = Socket::builder().connect(packet.host, packet.port)?;
			let mut wisp_socket = stream.into_async_rw().compat();
			tokio::io::copy_bidirectional(&mut socket, &mut wisp_socket).await?;
		}
		StreamType::Udp | StreamType::Other(_) => stream
			.close(CloseReason::ServerStreamInvalidInfo)
			.await
			.map_err(to_worker)?,
	}
	Ok(())
}

async fn ws_handler(ws: WebSocket, env: Env) -> Result<()> {
	let (tx, rx) = WebSocketWrapper::connect(ws);

	console_log!("Accepted websocket");

	let (server, fut) = ServerMux::new(rx.into_read(), tx.into_write(), 128, None)
		.await
		.map_err(to_worker)?
		.with_no_required_extensions();

	console_log!("Created mux");

	spawn_local(async move {
		console_warn!("Mux future result: {:?}", fut.await);
	});

	let connected_vec = Arc::new(Mutex::new(Vec::new()));

	let allowed_host_regex = env.var("allowed_host_regex").ok().and_then(|x| {
		let regex = Regex::try_from(x.to_string()).ok();
		if regex.is_none() {
			console_warn!("allowed_host_regex was invalid. continuing without allowed_host_regex");
		}
		regex
	});

	while let Some((packet, stream)) = server.wait_for_stream().await {
		let connected_vec = connected_vec.clone();
		let stream_ident = (packet.host.clone(), packet.port);
		let mut locked = connected_vec.lock().await;
		if locked.contains(&stream_ident) || locked.len() >= 6 {
			stream
				.close(CloseReason::ServerStreamThrottled)
				.await
				.map_err(to_worker)?;
			console_warn!("Blocked stream creation because one stream for that combo was already created or too many sockets were created");
			continue;
		}
		if let Some(ref regex) = allowed_host_regex {
			if !regex.is_match(&packet.host) {
				stream
					.close(CloseReason::ServerStreamBlockedAddress)
					.await
					.map_err(to_worker)?;
			}
		}
		locked.push(stream_ident.clone());
		drop(locked);
		console_log!("Created stream");
		spawn_local(async move {
			console_warn!(
				"Stream handle future result: {:?}",
				stream_handler(packet, stream).await
			);
			connected_vec.lock().await.retain(|x| *x != stream_ident);
		})
	}

	Ok(())
}

// TOTP-seeded URL gate (tty backlog item 6, 2026-12-22): the request
// path must be /<code>, where code is the first 16 bytes of
// HMAC-SHA256(seed, "wisp-url-v1:" + counter), base64url without
// padding, counter = floor(unix_seconds / 60). The seed is the
// WISP_TOTP_SEED secret (32 random bytes, base64url); the tty page
// holds the same seed (embedded obfuscated for the default
// endpoint) and mints a fresh code per dial. Codes for
// counter-1/0/+1 are accepted for clock skew. An optional
// WISP_TOTP_SEED_PREV is also accepted, so seed rotation has no
// page/secret race: rotation sets PREV=old, SEED=new, deploys the
// page, and cached old pages keep working. Fail closed: no valid
// WISP_TOTP_SEED configured, no relay. A malformed PREV is ignored
// (it never opens the relay; only a valid current seed gates).
fn wisp_code(seed: &[u8], counter: u64) -> String {
	let mut mac = Hmac::<Sha256>::new_from_slice(seed).expect("HMAC accepts any key length");
	mac.update(format!("wisp-url-v1:{counter}").as_bytes());
	URL_SAFE_NO_PAD.encode(&mac.finalize().into_bytes()[..16])
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
	a.len() == b.len()
		&& a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn seed_from(env: &Env, name: &str) -> Option<Vec<u8>> {
	env.secret(name)
		.ok()
		.and_then(|s| URL_SAFE_NO_PAD.decode(s.to_string().trim()).ok())
		.filter(|s| s.len() == 32)
}

fn gate(req: &Request, env: &Env) -> Result<Option<Response>> {
	let Some(seed) = seed_from(env, "WISP_TOTP_SEED") else {
		return Ok(Some(Response::error("wisp gate not configured", 503)?));
	};
	let prev = seed_from(env, "WISP_TOTP_SEED_PREV");
	let counter = Date::now().as_millis() / 60_000;
	let given = req.path();
	let mut ok = false;
	for c in [counter.wrapping_sub(1), counter, counter + 1] {
		ok |= ct_eq(given.as_bytes(), format!("/{}", wisp_code(&seed, c)).as_bytes());
		if let Some(prev) = &prev {
			ok |= ct_eq(given.as_bytes(), format!("/{}", wisp_code(prev, c)).as_bytes());
		}
	}
	if ok {
		Ok(None)
	} else {
		Ok(Some(Response::error("unauthorized", 401)?))
	}
}

#[event(fetch)]
async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
	if let Some(resp) = gate(&req, &env)? {
		return Ok(resp);
	}

	if req.headers().get("Upgrade")?.unwrap_or_default() != "websocket" {
		return Ok(
			Response::from_body(ResponseBody::Body(include_bytes!("426.jpg").to_vec()))?
				.with_status(426)
				.with_headers(Headers::from_iter(
					[("Content-Type", "image/jpeg")].into_iter(),
				)),
		);
	}

	let pair = WebSocketPair::new()?;
	pair.server.accept()?;
	let server = pair.server;

	spawn_local(async move {
		let _ = ws_handler(server.as_ref().clone(), env).await;
	});

	Response::from_websocket(pair.client)
}
