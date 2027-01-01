export type TrustState = "verified" | "unverified" | "key_changed";
export type MessageDeliveryStatus = "queued" | "unconfirmed" | "relay_accepted" | "acked" | "received" | "failed";
export type LocalMessageStatus = "pending" | "queued" | "held" | "cancelled" | "not_queued" | "unknown" | "unavailable";
export type MessageKind = "text" | "attachment" | "call_event" | "unsupported_binary";
export type CallPhase =
  | "idle"
  | "outgoing_ringing"
  | "incoming_ringing"
  | "connecting"
  | "connected"
  | "declined"
  | "ended"
  | "failed";
export type MediaAuthCode =
  | "undetermined"
  | "requesting"
  | "granted"
  | "denied"
  | "restricted"
  | "unavailable"
  | "busy"
  | "backend_error";

export type ThemePreference = "system" | "light" | "dark";
export type NavSection = "conversations" | "calls" | "contacts" | "recovery" | "settings";

export interface AccountInfo {
  account_hex: string;
  device_hex: string;
  label: string;
  has_root_authority: boolean;
  protection_marker: string;
}

export interface PrivacyPolicy {
  retention_days: number;
  auto_lock_minutes: number;
  hide_previews_when_locked: boolean;
  no_clobber_downloads: boolean;
}

export interface ContactItem {
  peer_hex: string;
  label: string;
  trust: TrustState;
  unread: number;
  last_preview: string;
  last_timestamp_s: number;
  session_active: boolean;
  key_confirmed: boolean;
}

export interface DeviceItem {
  device_hex: string;
  label: string;
  role: "root" | "linked";
  status: "active" | "revoked";
  issued_at_s: number;
  revoked_at_s: number;
  is_self: boolean;
}

export interface EndpointItem {
  role: string;
  h2_port: number;
  h3_port: number;
  ca_cert_path: string;
  spki_pin_prefix: string;
}

export interface MediaPermissionItem {
  code: MediaAuthCode;
  label: string;
  has_hardware: boolean;
}

export interface PermissionsState {
  microphone: MediaPermissionItem;
  camera: MediaPermissionItem;
  can_fallback_audio_only: boolean;
  bundle_identity: string;
}

export interface MediaDeviceOption {
  id: string;
  name: string;
  is_default: boolean;
}

export interface MediaDevicesInventory {
  microphones: MediaDeviceOption[];
  speakers: MediaDeviceOption[];
  cameras: MediaDeviceOption[];
  preferred_mic_id: string;
  preferred_speaker_id: string;
  preferred_cam_id: string;
}

export interface CapabilityEntry {
  name: string;
  state: "active" | "unverified" | "unavailable";
  detail: string;
  compiled: boolean;
  available: boolean;
  enabled: boolean;
  negotiated: boolean;
  verified: boolean;
  production_approved: boolean;
}

export interface SecurityCapabilities {
  platform: string;
  summary_text: string;
  entries: CapabilityEntry[];
}

export interface AudioCallbackTiming {
  total: number;
  missed: number;
  samples: number;
  median_ns: number;
  p90_ns: number;
  p95_ns: number;
  p99_ns: number;
  max_ns: number;
}

export interface CallMediaTelemetry {
  active: boolean;
  phase: string;
  call_id: string;
  running: boolean;
  peer_connected: boolean;
  local_udp_port: number;
  peer_udp_port: number;
  tx_audio_frames: number;
  rx_audio_frames: number;
  tx_video_frames: number;
  rx_video_frames: number;
  tx_bytes: number;
  rx_bytes: number;
  decrypt_failures: number;
  audio_plc_frames?: number;
  audio_fec_frames?: number;
  mic_discarded?: number;
  capture_callback?: AudioCallbackTiming;
  render_callback?: AudioCallbackTiming;
  playout_overflows?: number;
  playout_underruns?: number;
  capture_drops?: number;
  rate_skips?: number;
  encode_failures?: number;
  video_queue_drops?: number;
  video_sender_expired?: number;
  video_sync_rejected?: number;
  video_reference_only?: number;
  video_published?: number;
  native_surface?: boolean;
  native_surface_failed?: boolean;
  native_remote_presented?: number;
  native_local_presented?: number;
  native_remote_p95_us?: number;
  native_local_p95_us?: number;
  video_decode_errors?: number;
  audio_resets?: number;
  playout_overruns?: number;
  playout_skipped?: number;
  playout_timer_failures?: number;
  video_incomplete_drops?: number;
  reordered_fragments?: number;
  target_bitrate_bps?: number;
  target_fps?: number;
  jitter_ms?: number;
  loss_permille?: number;
  video_codec?: string;
  tx_video_codec?: string;
  local_mic_rms: number;
  local_video_jpeg_b64?: string;
  remote_video_jpeg_b64?: string;
  last_error: string;
}

export interface ActiveCallState {
  active: boolean;
  call_id: string;
  peer_hex: string;
  peer_label: string;
  direction: string;
  video: boolean;
  phase: CallPhase | string;
  muted: boolean;
  camera_off: boolean;
  audio_only_fallback: boolean;
  synthetic_media?: boolean;
  local_udp_port?: number;
  peer_udp_port?: number;
  started_at_s: number;
  connected_at_s: number;
  transport_note: string;
  telemetry?: CallMediaTelemetry;
}

export interface CallRecordItem {
  call_id: string;
  peer_hex: string;
  peer_label: string;
  direction: "outgoing" | "incoming";
  video: boolean;
  status: string;
  started_at_s: number;
  connected_at_s: number;
  ended_at_s: number;
}

export interface RecoveryPolicy {
  root_algorithm: string;
  veto_window_seconds: number;
  veto_starts_after: string;
  access_rule: string;
  partition_note: string;
  hardware_status: string;
}

export interface BootstrapState {
  unlocked: boolean;
  vault_exists: boolean;
  vault_root: string;
  preview_mode: boolean;
  profile_token: string;
  os_color_scheme: "dark" | "light";
  gate_d_production_open: boolean;
  gate_g_production_open: boolean;
  directory?: { state: "unavailable" | "stale" } |
    { state: "current"; issued_at_s: number; expires_at_s: number; max_age_s: number };
  connectivity: {
    state: "connected" | "offline" | "degraded" | "unconfigured";
    summary: string;
  };
  outbox: {
    available?: boolean;
    total_entries: number;
    total_bytes: number;
    max_entries: number;
    max_per_peer: number;
    max_total_bytes: number;
  };
  permissions: PermissionsState;
  media_devices: MediaDevicesInventory;
  security: SecurityCapabilities;
  account?: AccountInfo;
  privacy?: PrivacyPolicy;
  contacts?: ContactItem[];
  devices?: DeviceItem[];
  endpoints?: EndpointItem[];
  active_call: ActiveCallState;
  call_history: CallRecordItem[];
  recovery_policy: RecoveryPolicy;
}

export interface CallEventMeta {
  signal_kind: "offer" | "accept" | "reject" | "end";
  call_id: string;
  video: boolean;
  summary: string;
}

export interface ChatMessage {
  msg_id: string;
  kind?: MessageKind;
  direction: "outgoing" | "incoming";
  epoch: number;
  msg_index: number;
  status: MessageDeliveryStatus;
  local_status?: LocalMessageStatus;
  timestamp_s: number;
  body: string;
  call_event?: CallEventMeta;
  byte_length?: number;
  diagnostic_reason?: string;
}

export interface MessagesListResponse {
  peer_hex: string;
  pending_outbox_for_peer: number;
  outbox_available?: boolean;
  messages: ChatMessage[];
}

export interface SafetyNumberResponse {
  peer_hex: string;
  identity_pinned: boolean;
  safety_number: string;
  key_changed: boolean;
}

export interface QrPairingResponse {
  uri: string;
  version: number;
  size: number;
  modules: string;
}

export interface StudioPollResponse {
  mic_active: boolean;
  mic_rms: number;
  tone_active: boolean;
  camera_active: boolean;
  camera_jpeg_b64: string;
  status_note: string;
}

export interface OutboxEntryItem {
  peer_hex: string;
  seq: number;
  wire_bytes: number;
  authenticated_mac: boolean;
  held_for_review: boolean;
}

export interface BridgeEnvelope<T> {
  ok: boolean;
  state_version: number;
  correlation_id: string;
  data?: T;
  error_code?: string;
  error?: string;
}
