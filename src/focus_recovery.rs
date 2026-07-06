//! Watchdog + recovery for injected VIDEO_FOCUS_REQUEST (0x8007) minimize attempts.
//!
//! The aa-minimize WASM script injects `VIDEO_FOCUS_REQUEST { mode: NATIVE }`
//! to minimize Android Auto while keeping audio. Under heavy video load the
//! focus handshake sometimes never completes: no `VIDEO_FOCUS_NOTIFICATION`
//! (0x8008) comes back and the whole link goes silent within a second, after
//! which either the stall detector (`timeout_secs`) or the endpoint read
//! timeout kills the session (~10-15 s of frozen head unit, then reconnect).
//!
//! This module turns that hard disconnect into a supervised grace window:
//!
//! * `observe_packet` (called from `pkt_modify_hook` for every decrypted
//!   packet) arms the watchdog when an outgoing 0x8007 with
//!   mode=NATIVE/NATIVE_TRANSIENT passes on the learned video channel, and
//!   disarms it when any 0x8008 notification shows up (handshake completed).
//! * `transfer_monitor` polls [`FocusRecovery::due_action`] every 100 ms and
//!   executes the escalation steps: control-channel PING_REQUEST probes to
//!   both sides at +2 s, a `VIDEO_FOCUS_REQUEST { mode: PROJECTED }` un-wedge
//!   attempt at +4 s, and gives up when the grace window expires. While the
//!   watchdog is active the stall detector is suppressed so the session gets
//!   a chance to recover instead of being torn down.
//!
//! Everything is atomics; the state is shared between both proxy tasks and
//! the transfer monitor.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::time::Instant;

use crate::mitm::ProxyType;

const MSG_VIDEO_FOCUS_REQUEST: u16 = 0x8007;
const MSG_VIDEO_FOCUS_NOTIFICATION: u16 = 0x8008;
const MSG_PING_RESPONSE: u16 = 0x000C;

const VIDEO_FOCUS_PROJECTED: u64 = 1;
const VIDEO_FOCUS_NATIVE: u64 = 2;
const VIDEO_FOCUS_NATIVE_TRANSIENT: u64 = 3;

// ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST — single-frame injected packet,
// same flags the WASM script and display.rs use for injections.
pub const PKT_FLAGS_SINGLE: u8 =
    crate::mitm::ENCRYPTED | crate::mitm::FRAME_TYPE_FIRST | crate::mitm::FRAME_TYPE_LAST;

// Escalation timeline, milliseconds since arming.
const PING_AFTER_MS: u64 = 2_000;
const PROJECTED_AFTER_MS: u64 = 4_000;

const STAGE_IDLE: u8 = 0;
const STAGE_ARMED: u8 = 1;
const STAGE_PINGED: u8 = 2;
const STAGE_PROJECTED: u8 = 3;

const NAME: &str = "<i><bright-black> focus-recovery: </>";

/// Escalation step that `transfer_monitor` must execute.
#[derive(Debug, PartialEq)]
pub enum RecoveryAction {
    /// Send a control-channel PING_REQUEST to both HU and MD.
    SendPings,
    /// Send VIDEO_FOCUS_REQUEST { mode: PROJECTED } on the given video channel.
    SendProjected(u8),
    /// Grace window expired without a handshake; normal stall handling resumes.
    GiveUp,
}

pub struct FocusRecovery {
    enabled: bool,
    grace_ms: u64,
    start: Instant,
    /// Milliseconds since `start` when the watchdog was armed; u64::MAX = idle.
    armed_at_ms: AtomicU64,
    stage: AtomicU8,
    /// Video channel learned from VIDEO_FOCUS_NOTIFICATION traffic; 0 = unknown.
    video_channel: AtomicU8,
    /// Test hook: added to the monotonic clock. Always 0 in production.
    clock_offset_ms: AtomicU64,
}

impl FocusRecovery {
    pub fn new(enabled: bool, grace_secs: u16) -> Self {
        Self {
            enabled,
            grace_ms: (grace_secs as u64) * 1000,
            start: Instant::now(),
            armed_at_ms: AtomicU64::new(u64::MAX),
            stage: AtomicU8::new(STAGE_IDLE),
            video_channel: AtomicU8::new(0),
            clock_offset_ms: AtomicU64::new(0),
        }
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64 + self.clock_offset_ms.load(Ordering::Relaxed)
    }

    /// True while a minimize attempt is being supervised — the stall detector
    /// must not tear the session down in this state.
    pub fn is_active(&self) -> bool {
        self.enabled && self.stage.load(Ordering::Relaxed) != STAGE_IDLE
    }

    /// Inspect every decrypted packet passing through pkt_modify_hook.
    /// Cheap: two byte compares unless it is a focus/ping message.
    pub fn observe_packet(&self, proxy_type: ProxyType, channel: u8, payload: &[u8]) {
        if !self.enabled || payload.len() < 2 {
            return;
        }
        let message_id = u16::from_be_bytes([payload[0], payload[1]]);

        match message_id {
            MSG_VIDEO_FOCUS_NOTIFICATION => {
                // Only video channels carry this message; learn the channel and
                // treat any notification as a completed handshake.
                if parse_varint_field(&payload[2..], 1).is_some() {
                    self.video_channel.store(channel, Ordering::Relaxed);
                    self.disarm("VIDEO_FOCUS_NOTIFICATION received");
                }
            }
            MSG_VIDEO_FOCUS_REQUEST => {
                // 0x8007 is also INSTRUMENT_CLUSTER_NAVIGATION_CURRENT_POSITION
                // on navigation channels — only arm on the learned video channel.
                let video_ch = self.video_channel.load(Ordering::Relaxed);
                if video_ch == 0 || channel != video_ch {
                    return;
                }
                match parse_varint_field(&payload[2..], 2) {
                    Some(VIDEO_FOCUS_NATIVE) | Some(VIDEO_FOCUS_NATIVE_TRANSIENT) => {
                        self.arm(channel)
                    }
                    // PROJECTED requests include our own recovery injection —
                    // never arm on them.
                    Some(VIDEO_FOCUS_PROJECTED) | _ => {}
                }
            }
            MSG_PING_RESPONSE if channel == 0 && self.is_active() => {
                // Somebody answered our probe — that side of the link is alive.
                log::info!(
                    "{} 🔎 PING_RESPONSE seen on {} task while supervising — that endpoint is alive",
                    NAME,
                    crate::mitm::get_name(proxy_type),
                );
            }
            _ => {}
        }
    }

    fn arm(&self, channel: u8) {
        if self.stage.load(Ordering::Relaxed) != STAGE_IDLE {
            // Already supervising an attempt; keep the original timeline.
            return;
        }
        self.armed_at_ms.store(self.now_ms(), Ordering::Relaxed);
        self.stage.store(STAGE_ARMED, Ordering::Relaxed);
        log::info!(
            "{} 🛡️ armed: VIDEO_FOCUS_REQUEST(NATIVE) injected on channel {:#04x}; awaiting 0x8008 handshake (grace {}s)",
            NAME,
            channel,
            self.grace_ms / 1000
        );
    }

    fn disarm(&self, why: &str) {
        let stage = self.stage.swap(STAGE_IDLE, Ordering::Relaxed);
        if stage == STAGE_IDLE {
            return;
        }
        let armed_at = self.armed_at_ms.swap(u64::MAX, Ordering::Relaxed);
        let elapsed = self.now_ms().saturating_sub(armed_at);
        if stage == STAGE_ARMED && elapsed < PING_AFTER_MS {
            log::info!("{} ✅ handshake completed in {} ms ({})", NAME, elapsed, why);
        } else {
            log::info!(
                "{} ✅ recovered after {} ms at stage {} ({})",
                NAME,
                elapsed,
                stage,
                why
            );
        }
    }

    /// Polled by transfer_monitor every ~100 ms. Returns the next escalation
    /// step to execute, if one is due.
    pub fn due_action(&self) -> Option<RecoveryAction> {
        if !self.is_active() {
            return None;
        }
        let armed_at = self.armed_at_ms.load(Ordering::Relaxed);
        if armed_at == u64::MAX {
            return None;
        }
        let elapsed = self.now_ms().saturating_sub(armed_at);
        let stage = self.stage.load(Ordering::Relaxed);

        if elapsed >= self.grace_ms {
            self.stage.store(STAGE_IDLE, Ordering::Relaxed);
            self.armed_at_ms.store(u64::MAX, Ordering::Relaxed);
            log::warn!(
                "{} ⏳ grace window expired after {} ms without a focus handshake; resuming normal stall handling",
                NAME,
                elapsed
            );
            return Some(RecoveryAction::GiveUp);
        }
        if stage == STAGE_ARMED && elapsed >= PING_AFTER_MS {
            self.stage.store(STAGE_PINGED, Ordering::Relaxed);
            log::warn!(
                "{} ⚠️ no focus handshake after {} ms — probing both endpoints with PING_REQUEST",
                NAME,
                elapsed
            );
            return Some(RecoveryAction::SendPings);
        }
        if stage == STAGE_PINGED && elapsed >= PROJECTED_AFTER_MS {
            self.stage.store(STAGE_PROJECTED, Ordering::Relaxed);
            let ch = self.video_channel.load(Ordering::Relaxed);
            log::warn!(
                "{} ⚠️ still no handshake after {} ms — injecting VIDEO_FOCUS_REQUEST(PROJECTED) on channel {:#04x} to un-wedge",
                NAME,
                elapsed,
                ch
            );
            return Some(RecoveryAction::SendProjected(ch));
        }
        None
    }

    /// Control-channel PingRequest { timestamp: 1 } payload.
    pub fn ping_request_payload() -> Vec<u8> {
        vec![0x00, 0x0B, 0x08, 0x01]
    }

    /// VideoFocusRequestNotification { mode: PROJECTED, reason: UNKNOWN } payload.
    pub fn projected_request_payload() -> Vec<u8> {
        vec![0x80, 0x07, 0x10, 0x01, 0x18, 0x00]
    }
}

/// Minimal protobuf walk: returns the varint value of `field` in `data`,
/// skipping other fields. Returns None on any parse trouble.
fn parse_varint_field(data: &[u8], field: u32) -> Option<u64> {
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let (f, wire) = ((tag >> 3) as u32, tag & 0x7);
        if f == field && wire == 0 {
            return read_varint(data, &mut pos);
        }
        match wire {
            0 => {
                read_varint(data, &mut pos)?;
            }
            1 => pos = pos.checked_add(8).filter(|&p| p <= data.len())?,
            2 => {
                let len = read_varint(data, &mut pos)? as usize;
                pos = pos.checked_add(len).filter(|&p| p <= data.len())?;
            }
            5 => pos = pos.checked_add(4).filter(|&p| p <= data.len())?,
            _ => return None,
        }
    }
    None
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_focus_request_mode() {
        // [msg_id 0x8007][field2 varint 2][field3 varint 0]
        let payload = [0x80, 0x07, 0x10, 0x02, 0x18, 0x00];
        assert_eq!(parse_varint_field(&payload[2..], 2), Some(2));
    }

    #[test]
    fn arms_and_disarms_on_handshake() {
        let rec = FocusRecovery::new(true, 20);
        // Learn video channel from a notification (focus PROJECTED, field 1).
        rec.observe_packet(ProxyType::MobileDevice, 0x11, &[0x80, 0x08, 0x08, 0x01]);
        assert!(!rec.is_active());
        // NATIVE request on the learned channel arms.
        rec.observe_packet(ProxyType::HeadUnit, 0x11, &[0x80, 0x07, 0x10, 0x02, 0x18, 0x00]);
        assert!(rec.is_active());
        // Notification disarms.
        rec.observe_packet(ProxyType::MobileDevice, 0x11, &[0x80, 0x08, 0x08, 0x02]);
        assert!(!rec.is_active());
    }

    #[test]
    fn ignores_foreign_channels_and_projected() {
        let rec = FocusRecovery::new(true, 20);
        rec.observe_packet(ProxyType::MobileDevice, 0x11, &[0x80, 0x08, 0x08, 0x01]);
        // 0x8007 on the nav channel (INSTRUMENT_CLUSTER...) must not arm.
        rec.observe_packet(ProxyType::HeadUnit, 0x0F, &[0x80, 0x07, 0x10, 0x02]);
        assert!(!rec.is_active());
        // PROJECTED request (our own recovery) must not arm.
        rec.observe_packet(ProxyType::HeadUnit, 0x11, &[0x80, 0x07, 0x10, 0x01, 0x18, 0x00]);
        assert!(!rec.is_active());
    }

    #[test]
    fn escalates_after_timeouts() {
        let rec = FocusRecovery::new(true, 20);
        rec.observe_packet(ProxyType::MobileDevice, 0x11, &[0x80, 0x08, 0x08, 0x01]);
        rec.observe_packet(ProxyType::HeadUnit, 0x11, &[0x80, 0x07, 0x10, 0x02, 0x18, 0x00]);
        // Simulate time passing by advancing the test clock.
        rec.clock_offset_ms.store(PING_AFTER_MS, Ordering::Relaxed);
        assert_eq!(rec.due_action(), Some(RecoveryAction::SendPings));
        rec.clock_offset_ms
            .store(PROJECTED_AFTER_MS, Ordering::Relaxed);
        assert_eq!(rec.due_action(), Some(RecoveryAction::SendProjected(0x11)));
        rec.clock_offset_ms.store(20_000, Ordering::Relaxed);
        assert_eq!(rec.due_action(), Some(RecoveryAction::GiveUp));
        assert!(!rec.is_active());
    }

    #[test]
    fn disabled_never_arms() {
        let rec = FocusRecovery::new(false, 20);
        rec.observe_packet(ProxyType::MobileDevice, 0x11, &[0x80, 0x08, 0x08, 0x01]);
        rec.observe_packet(ProxyType::HeadUnit, 0x11, &[0x80, 0x07, 0x10, 0x02, 0x18, 0x00]);
        assert!(!rec.is_active());
        assert_eq!(rec.due_action(), None);
    }
}
