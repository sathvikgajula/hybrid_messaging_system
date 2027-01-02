import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type {
  BootstrapState,
  BridgeEnvelope,
  CallMediaTelemetry,
  ChatMessage,
  MessagesListResponse,
  OutboxEntryItem,
  QrPairingResponse,
  SafetyNumberResponse,
  StudioPollResponse,
} from "../types/bridge";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export type VideoRect = [number, number, number, number];

export interface BridgeTransport {
  call<T>(command: string, token: string, args?: Record<string, unknown>): Promise<T>;
  setVideoSurface?(profileToken: string, callId: string, remote: VideoRect, local: VideoRect): Promise<boolean>;
  pollVideoFrames?(
    token: string,
    lastRemoteSeq: number,
    lastLocalSeq: number
  ): Promise<ArrayBuffer | null>;
}

let corrCounter = 0;

class TauriNativeBridge implements BridgeTransport {
  // Order detach before a subsequent mount, including a same-call remount.
  private surfaceQueue = Promise.resolve(false);

  setVideoSurface(profileToken: string, callId: string, remote: VideoRect, local: VideoRect) {
    const send = async () => {
      if (getCurrentWindow().label !== "main") return false;
      return invoke<boolean>("set_video_surface", { profileToken, callId, remote, local });
    };
    this.surfaceQueue = this.surfaceQueue.then(send, send);
    return this.surfaceQueue;
  }

  async call<T>(command: string, token: string, args: Record<string, unknown> = {}): Promise<T> {
    const cid = `req-${++corrCounter}-${Date.now()}`;
    const raw = await invoke<string>("sealed_invoke", {
      command,
      profileToken: token,
      correlationId: cid,
      argsJson: JSON.stringify(args),
    });
    const env = JSON.parse(raw) as BridgeEnvelope<T>;
    if (!env.ok || env.data === undefined) {
      throw new Error(env.error || `Native bridge error (${env.error_code ?? "UNKNOWN"})`);
    }
    return env.data;
  }

  async pollVideoFrames(
    token: string,
    lastRemoteSeq: number,
    lastLocalSeq: number
  ): Promise<ArrayBuffer | null> {
    const buf = await invoke<ArrayBuffer>("sealed_poll_video_frame", {
      profileToken: token,
      lastRemoteSeq,
      lastLocalSeq,
    });
    return buf && buf.byteLength >= 16 ? buf : null;
  }
}

// Synthetic in-browser harness adapter ONLY for Vitest / Playwright visual exploration & unit tests.
// Live packaged Tauri 2 app ALWAYS uses TauriNativeBridge -> C++23 sealed_bridge_invoke.
export class SyntheticFixtureBridge implements BridgeTransport {
  private unlocked = true;
  private token = "fixture-session-token-000000000000000000000000";
  private label = "Alice";
  private contacts = [
    {
      peer_hex: "b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b80123456789abcdef",
      label: "Bob",
      trust: "verified" as const,
      unread: 0,
      last_preview: "Safety number confirmed. Pure-PQ D2b ratchet active.",
      last_timestamp_s: 1797338520,
      session_active: true,
      key_confirmed: true,
    },
    {
      peer_hex: "c4d19f207b3a8e5c1f0d2b4e6a8c9e0f1a2b3c4d5e6f708192a3b4c5d6e7f809",
      label: "Carol",
      trust: "unverified" as const,
      unread: 2,
      last_preview: "[Encrypted attachment: spec-v3.pdf · 3-of-5 RS]",
      last_timestamp_s: 1797294000,
      session_active: true,
      key_confirmed: false,
    },
    {
      peer_hex: "d91e5b720f4a6c8e2b1d3f5a7c9e0b2d4f6a8c1e3b5d7f9a0c2e4b6d8f1a3c5e",
      label: "David (Key Changed)",
      trust: "key_changed" as const,
      unread: 0,
      last_preview: "Different key rejected. Compare the original safety number.",
      last_timestamp_s: 1797210000,
      session_active: false,
      key_confirmed: false,
    },
  ];
  private messagesByPeer: Record<string, ChatMessage[]> = {
    b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b80123456789abcdef: [
      {
        msg_id: "m1",
        kind: "text",
        direction: "incoming",
        epoch: 0,
        msg_index: 0,
        status: "received",
        timestamp_s: 1797338400,
        body: "Hello Alice — ML-KEM-768 + ML-DSA-65 session initialized over our local pure-PQ HTTP/2 mailbox.",
      },
      {
        msg_id: "m2",
        kind: "text",
        direction: "outgoing",
        epoch: 1,
        msg_index: 0,
        status: "acked",
        local_status: "not_queued",
        timestamp_s: 1797338460,
        body: "Confirmed. All 60 digits of our ML-DSA-65 safety number match out of band.",
      },
      {
        msg_id: "m2b",
        kind: "call_event",
        direction: "outgoing",
        epoch: 1,
        msg_index: 1,
        status: "acked",
        local_status: "not_queued",
        timestamp_s: 1797338490,
        body: "",
        call_event: {
          signal_kind: "offer",
          call_id: "c1",
          video: false,
          summary: "Audio call",
        },
      },
      {
        msg_id: "m3",
        kind: "text",
        direction: "incoming",
        epoch: 1,
        msg_index: 2,
        status: "received",
        timestamp_s: 1797338520,
        body: "Safety number confirmed. Pure-PQ D2b ratchet active.",
      },
    ],
    c4d19f207b3a8e5c1f0d2b4e6a8c9e0f1a2b3c4d5e6f708192a3b4c5d6e7f809: [
      {
        msg_id: "m4",
        kind: "attachment",
        direction: "incoming",
        epoch: 0,
        msg_index: 0,
        status: "received",
        timestamp_s: 1797294000,
        body: "[Encrypted attachment: spec-v3.pdf · 3-of-5 RS]",
      },
    ],
  };
  private outboxEntries: OutboxEntryItem[] = [];
  private micCode: BootstrapState["permissions"]["microphone"]["code"] = "undetermined";
  private camCode: BootstrapState["permissions"]["camera"]["code"] = "undetermined";
  private micActive = false;
  private camActive = false;
  private callHistory: BootstrapState["call_history"] = [
    {
      call_id: "c1",
      peer_hex: "b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b80123456789abcdef",
      peer_label: "Bob",
      direction: "outgoing",
      video: false,
      status: "ended",
      started_at_s: 1797331000,
      connected_at_s: 1797331004,
      ended_at_s: 1797331420,
    },
    {
      call_id: "c2",
      peer_hex: "c4d19f207b3a8e5c1f0d2b4e6a8c9e0f1a2b3c4d5e6f708192a3b4c5d6e7f809",
      peer_label: "Carol",
      direction: "incoming",
      video: true,
      status: "declined",
      started_at_s: 1797280000,
      connected_at_s: 0,
      ended_at_s: 1797280015,
    },
  ];
  private activeCall: BootstrapState["active_call"] = {
    active: false,
    call_id: "",
    peer_hex: "",
    peer_label: "",
    direction: "",
    video: false,
    phase: "idle",
    muted: false,
    camera_off: false,
    audio_only_fallback: false,
    started_at_s: 0,
    connected_at_s: 0,
    transport_note: "",
  };

  constructor(opts?: { unlocked?: boolean }) {
    if (opts?.unlocked === false) this.unlocked = false;
  }

  private state(): BootstrapState {
    return {
      unlocked: this.unlocked,
      vault_exists: true,
      vault_root: "/local/sealed/preview-alice",
      preview_mode: true,
      profile_token: this.unlocked ? this.token : "",
      os_color_scheme: "dark",
      gate_d_production_open: false,
      gate_g_production_open: false,
      connectivity: {
        state: "connected",
        summary: "Pure-PQ HTTP/2 mailbox connected (127.0.0.1:19660)",
      },
      outbox: {
        total_entries: this.outboxEntries.length,
        total_bytes: this.outboxEntries.reduce((s, e) => s + e.wire_bytes, 0),
        max_entries: 256,
        max_per_peer: 64,
        max_total_bytes: 16 * 1024 * 1024,
      },
      permissions: {
        microphone: {
          code: this.micCode,
          label: this.micCode === "granted" ? "Allowed" : "Not requested",
          has_hardware: true,
        },
        camera: {
          code: this.camCode,
          label: this.camCode === "granted" ? "Allowed" : "Not requested",
          has_hardware: true,
        },
        can_fallback_audio_only: this.micCode === "granted" && this.camCode !== "granted",
        bundle_identity: "dev.sealed.preview (synthetic test fixture)",
      },
      media_devices: {
        microphones: [{ id: "mic-builtin", name: "MacBook Air Microphone", is_default: true }],
        speakers: [{ id: "spk-builtin", name: "MacBook Air Speakers", is_default: true }],
        cameras: [{ id: "cam-builtin", name: "FaceTime HD Camera", is_default: true }],
        preferred_mic_id: "mic-builtin",
        preferred_speaker_id: "spk-builtin",
        preferred_cam_id: "cam-builtin",
      },
      security: {
        platform: "macOS arm64",
        summary_text: "Post-quantum KEM ML-KEM-768: ACTIVE\nPost-quantum signatures ML-DSA-65: ACTIVE",
        entries: [
          {
            name: "Post-quantum KEM (FIPS 203 ML-KEM-768)",
            state: "active",
            detail: "OpenSSL 3.5+ EVP pure-PQ key establishment (no classical fallback).",
            compiled: true,
            available: true,
            enabled: true,
            negotiated: true,
            verified: true,
            production_approved: true,
          },
          {
            name: "Post-quantum signatures (FIPS 204 ML-DSA-65)",
            state: "active",
            detail: "Device identity credentials, prekey bundles, and pure-PQ TLS peer auth.",
            compiled: true,
            available: true,
            enabled: true,
            negotiated: true,
            verified: true,
            production_approved: true,
          },
          {
            name: "Direct messaging (sealed.v3.d2b.v1 FS/PCS)",
            state: "unverified",
            detail: "Isolated private preview active; production Gate D awaits independent external audit.",
            compiled: true,
            available: true,
            enabled: false,
            negotiated: true,
            verified: false,
            production_approved: false,
          },
          {
            name: "Group messaging (PQ MLS 0x0021 Gate G)",
            state: "unavailable",
            detail: "Disabled pending finalized IETF PQ MLS/HPKE RFCs and second-implementation interop.",
            compiled: false,
            available: false,
            enabled: false,
            negotiated: false,
            verified: false,
            production_approved: false,
          },
          {
            name: "Off-grid LoRa control plane (Meshtastic)",
            state: "unavailable",
            detail: "Hardware pending: requires physical two-radio Heltec LoRa 32 V3 field bench.",
            compiled: true,
            available: false,
            enabled: false,
            negotiated: false,
            verified: false,
            production_approved: false,
          },
          {
            name: "Confidential GPU + HDCP 2.3 protected scanout",
            state: "unavailable",
            detail: "Unavailable on standard consumer desktop hardware; renderer sees displayed plaintext.",
            compiled: false,
            available: false,
            enabled: false,
            negotiated: false,
            verified: false,
            production_approved: false,
          },
        ],
      },
      account: this.unlocked
        ? {
            account_hex: "1711d56204f5b0370c1a010b3eed83e2c905bac8946b564da7c3cd0bfcbb74e4",
            device_hex: "29cb718b9c8ef1fe9b25353f0f4b6bf39a4eb3ec14546d4fea956d13824e5d7c",
            label: this.label,
            has_root_authority: true,
            protection_marker: "SLWK v2 Argon2id (>=64 MiB) + SQLCipher schema 12",
          }
        : undefined,
      privacy: this.unlocked
        ? {
            retention_days: 14,
            auto_lock_minutes: 15,
            hide_previews_when_locked: true,
            no_clobber_downloads: true,
          }
        : undefined,
      contacts: this.unlocked ? this.contacts : undefined,
      devices: this.unlocked
        ? [
            {
              device_hex: "29cb718b9c8ef1fe9b25353f0f4b6bf39a4eb3ec14546d4fea956d13824e5d7c",
              label: "MacBook Air (Root)",
              role: "root",
              status: "active",
              issued_at_s: 1797200000,
              revoked_at_s: 0,
              is_self: true,
            },
          ]
        : undefined,
      endpoints: this.unlocked
        ? [
            {
              role: "mailbox",
              h2_port: 19660,
              h3_port: 19760,
              ca_cert_path: "/local/sealed/cluster/pki/ca.crt",
              spki_pin_prefix: "34880bcd11142e22",
            },
          ]
        : undefined,
      active_call: this.activeCall,
      call_history: this.callHistory,
      recovery_policy: {
        root_algorithm: "FIPS 205 SLH-DSA-SHAKE-192s (SLRA1/SLRR1)",
        veto_window_seconds: 604800,
        veto_starts_after: "Authenticated notice receipt (RREC1) AND quorum approvals",
        access_rule: "(2 of 3 family) AND (1 of 2 neighbors) AND separate physical hardware anchor",
        partition_note:
          "A network-partitioned device cannot force veto delivery; reboot elapsed-time evidence fails closed without external attestation.",
        hardware_status:
          "Hardware pending: physical discrete TPM 2.0 & two-radio Heltec LoRa 32 V3 bench required",
      },
    };
  }

  async call<T>(command: string, _token: string, args: Record<string, unknown> = {}): Promise<T> {
    switch (command) {
      case "bootstrap_state":
        return this.state() as T;
      case "vault_unlock":
      case "vault_create":
        if (!String(args.passphrase || "")) throw new Error("Passphrase required");
        this.unlocked = true;
        if (args.label) this.label = String(args.label);
        return this.state() as T;
      case "vault_lock":
      case "emergency_terminate":
        this.unlocked = false;
        this.micActive = false;
        this.camActive = false;
        this.activeCall = { ...this.activeCall, active: false, phase: "idle" };
        return this.state() as T;
      case "profile_rename":
        this.label = String(args.label || this.label);
        return this.state() as T;
      case "messages_list": {
        const ph = String(args.peer_hex || "");
        const resp: MessagesListResponse = {
          peer_hex: ph,
          pending_outbox_for_peer: this.outboxEntries.filter((e) => e.peer_hex === ph).length,
          messages: this.messagesByPeer[ph] || [],
        };
        return resp as T;
      }
      case "message_send": {
        const ph = String(args.peer_hex || "");
        if (this.contacts.some((c) => c.peer_hex === ph && c.trust === "key_changed")) {
          throw new Error("Peer key changed");
        }
        const body = String(args.body || "");
        const list = (this.messagesByPeer[ph] ||= []);
        const msg: ChatMessage = {
          msg_id: `m-${Date.now()}-${list.length}`,
          kind: "text",
          direction: "outgoing",
          epoch: 1,
          msg_index: list.length,
          status: "unconfirmed",
          local_status: "not_queued",
          timestamp_s: Math.floor(Date.now() / 1000),
          body,
        };
        list.push(msg);
        return { msg_id: msg.msg_id, epoch: 1, msg_index: msg.msg_index, seq: list.length, wire_bytes: body.length + 128, status: "relay_accepted" } as T;
      }
      case "contact_safety_number": {
        const ph = String(args.peer_hex || "");
        const resp: SafetyNumberResponse = {
          peer_hex: ph,
          identity_pinned: true,
          safety_number: "43690 96293 84805 22420 72436 93569 06676 96695 00700 83716 12611 47816",
          key_changed: this.contacts.some((c) => c.peer_hex === ph && c.trust === "key_changed"),
        };
        return resp as T;
      }
      case "contact_confirm_verified": {
        const ph = String(args.peer_hex || "");
        const expected = String(args.expected_full_safety_number || "").replace(/ /g, "");
        const changed = this.contacts.some((c) => c.peer_hex === ph && c.trust === "key_changed");
        if (changed !== Boolean(args.saw_key_change)) throw new Error("Repeat the comparison");
        if (!args.confirmed_full_comparison || expected !== "436909629384805224207243693569066769669500700837161261147816") {
          throw new Error("Safety number mismatch: all 60 digits must match before marking verified");
        }
        this.contacts = this.contacts.map((c) => (c.peer_hex === ph ? { ...c, trust: "verified" as const } : c));
        return this.state() as T;
      }
      case "contact_revoke_trust": {
        const ph = String(args.peer_hex || "");
        this.contacts = this.contacts.map((c) => (c.peer_hex === ph ? { ...c, trust: "unverified" as const } : c));
        return this.state() as T;
      }
      case "contact_remove": {
        const ph = String(args.peer_hex || "");
        this.contacts = this.contacts.filter((c) => c.peer_hex !== ph);
        return this.state() as T;
      }
      case "pairing_my_qr": {
        const size = 21;
        let mods = "";
        for (let y = 0; y < size; y++) {
          for (let x = 0; x < size; x++) {
            const finder =
              (x < 7 && y < 7) || (x >= size - 7 && y < 7) || (x < 7 && y >= size - 7);
            mods += finder || ((x * 7 + y * 13) % 3 === 0) ? "1" : "0";
          }
        }
        const resp: QrPairingResponse = {
          uri: "sealed://pair/v1?acct=1711d56204f5b0370c1a010b3eed83e2c905bac8946b564da7c3cd0bfcbb74e4&dev=29cb718b9c8ef1fe9b25353f0f4b6bf39a4eb3ec14546d4fea956d13824e5d7c&rvk=72966ed001967a0d6045e16434b2a67c0adf15e3b66e16e8d6be77368c5da1d3&lbl=alice&chk=e92c3492449425d5",
          version: 1,
          size,
          modules: mods,
        };
        return resp as T;
      }
      case "media_permission_request": {
        if (args.kind === "camera") this.camCode = "granted";
        else this.micCode = "granted";
        return this.state().permissions as T;
      }
      case "media_permissions_status":
        return this.state().permissions as T;
      case "media_open_settings":
        return { opened: true } as T;
      case "media_studio_start_mic":
        this.micActive = true;
        return { started: true } as T;
      case "media_studio_stop_mic":
        this.micActive = false;
        return { stopped: true } as T;
      case "media_studio_play_tone":
        return { playing: true } as T;
      case "media_studio_start_camera":
        this.camActive = true;
        return { started: true } as T;
      case "media_studio_stop_camera":
        this.camActive = false;
        return { stopped: true } as T;
      case "media_studio_poll": {
        const snap: StudioPollResponse = {
          mic_active: this.micActive,
          mic_rms: this.micActive ? 0.34 : 0,
          tone_active: false,
          camera_active: this.camActive,
          camera_jpeg_b64: "",
          status_note: this.micActive ? "Microphone level active locally (synthetic fixture)." : "",
        };
        return snap as T;
      }
      case "outbox_list":
        return { entries: this.outboxEntries } as T;
      case "diagnostics_tail":
        return { lines: ["[1797338400] Pure-PQ HTTP/2 mailbox connected (MLKEM768+mldsa65)"] } as T;
      case "mailbox_poll":
        return { new_messages: 0, new_call_events: 0, new_acks: 0, flushed: 0, connectivity: this.state().connectivity } as T;
      case "call_start": {
        const ph = String(args.peer_hex || "");
        const peer = this.contacts.find((c) => c.peer_hex === ph);
        const video = Boolean(args.video);
        const now = Math.floor(Date.now() / 1000);
        this.activeCall = {
          active: true,
          call_id: `fixture-call-${now}`,
          peer_hex: ph,
          peer_label: peer?.label ?? "Peer",
          direction: "outgoing",
          video,
          phase: "outgoing_ringing",
          muted: false,
          camera_off: false,
          audio_only_fallback: false,
          local_udp_port: 49200,
          peer_udp_port: 0,
          started_at_s: now,
          connected_at_s: 0,
          transport_note: "Authenticated D2b SCALL1 offer sent (synthetic fixture)",
        };
        return this.state() as T;
      }
      case "call_accept": {
        const now = Math.floor(Date.now() / 1000);
        this.activeCall = {
          ...this.activeCall,
          active: true,
          phase: "connected",
          connected_at_s: now,
          local_udp_port: 49201,
          peer_udp_port: 49200,
          transport_note: "Connected: RFC 9605 SFrame AES-256-GCM + libopus 48 kHz (synthetic fixture)",
        };
        return this.state() as T;
      }
      case "call_toggle_mute":
        this.activeCall = { ...this.activeCall, muted: !this.activeCall.muted };
        return this.state() as T;
      case "call_toggle_camera":
        this.activeCall = { ...this.activeCall, camera_off: !this.activeCall.camera_off };
        return this.state() as T;
      case "call_hangup":
      case "call_decline":
        this.activeCall = { ...this.activeCall, active: false, phase: "idle" };
        return this.state() as T;
      case "call_poll_media": {
        const t: CallMediaTelemetry = {
          active: this.activeCall.active,
          phase: this.activeCall.phase,
          call_id: this.activeCall.call_id,
          running: this.activeCall.phase === "connected",
          peer_connected: this.activeCall.phase === "connected",
          local_udp_port: this.activeCall.local_udp_port ?? 0,
          peer_udp_port: this.activeCall.peer_udp_port ?? 0,
          tx_audio_frames: this.activeCall.phase === "connected" ? 42 : 0,
          rx_audio_frames: this.activeCall.phase === "connected" ? 40 : 0,
          tx_video_frames: this.activeCall.phase === "connected" && this.activeCall.video ? 15 : 0,
          rx_video_frames: this.activeCall.phase === "connected" && this.activeCall.video ? 14 : 0,
          tx_bytes: this.activeCall.phase === "connected" ? 18420 : 0,
          rx_bytes: this.activeCall.phase === "connected" ? 17910 : 0,
          decrypt_failures: 0,
          local_mic_rms: this.activeCall.phase === "connected" && !this.activeCall.muted ? 0.28 : 0,
          local_video_jpeg_b64: "",
          remote_video_jpeg_b64: "",
          last_error: "",
        };
        return t as T;
      }
      case "media_select_devices":
        return this.state().media_devices as T;
      case "network_health_check":
        return { healthy: true, port: 19660 } as T;
      default:
        return this.state() as T;
    }
  }
}

export function createDefaultBridge(): BridgeTransport {
  if (isTauriRuntime()) {
    return new TauriNativeBridge();
  }
  return new SyntheticFixtureBridge();
}
