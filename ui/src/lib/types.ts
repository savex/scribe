// The view models of `scribe-ui-core` (crates/ui-core/src/view.rs) as the Tauri commands return
// them: plain JSON, strings already formatted. The front end only draws these.

export type Section = "main" | "modules" | "more";
export type Tone = "countdown" | "ok" | "info" | "warn" | "error" | "critical" | "quiet";
export type Level = "ok" | "info" | "warn" | "error";

export interface Header {
  version: string;
  clock: string;
  uptime: string;
  run_state: string;
  run_detail: string;
  mode: string;
  profile: string;
  refresh: string;
  frozen: boolean;
  learn_left: string | null;
}

export interface Flows {
  total: string;
  new_per_s: string;
  payloads_per_s: string;
  dns_per_s: string;
  dropped: string;
  dropped_critical: boolean;
  quic_held: string;
}

export interface Hosts {
  total: string;
  new: string;
  plaintext: string;
  unresolved: string;
  alerts_open: string;
  alerts_acked: string;
  alerts_critical: boolean;
}

export interface SensorLine {
  name: string;
  health: string;
  attribution: string | null;
  critical: boolean;
}

export interface Sink {
  name: string;
  kind: string;
  health: string;
  detail: string;
  critical: boolean;
}

export interface ModuleChip {
  id: string;
  state: string;
  critical: boolean;
}

export interface Summary {
  header: Header;
  flows: Flows;
  hosts: Hosts;
  sensor: SensorLine;
  store: { state: Sink; sinks: Sink[]; modules: ModuleChip[] };
  critical: { kind: string; detail: string }[];
}

export interface Tab {
  key: string;
  label: string;
  active: boolean;
  section: Section;
}

export interface KeyItem {
  key: string;
  label: string;
  active: boolean;
}

export interface Pending {
  key: string;
  label: string;
  from: string;
  to: string;
  ms_left: number;
}

export interface StatusBar {
  pending: Pending[];
  message: { level: Level; text: string } | null;
  critical: string[];
  connection: string;
  connected: boolean;
  text: string;
  tone: Tone;
}

export type Banner =
  | { banner: "connecting"; socket: string }
  | { banner: "unreachable"; socket: string; error: string; retry_in: string }
  | { banner: "refused"; socket: string; error: string }
  | { banner: "version_mismatch"; daemon_version: string; daemon_api: number; our_api: number; text: string }
  | { banner: "hibernating"; until: string | null; by: string }
  | { banner: "first_launch"; text: string }
  | { banner: "module_failed"; modules: string[]; text: string };

export interface HostRow {
  index: number;
  name: string;
  conns: string;
  requests: string;
  sent: string;
  last: string;
  security: string;
  flags: string[];
  plaintext: boolean;
  new: boolean;
  alerted: boolean;
  selected: boolean;
}

export interface AlertRow {
  id: number;
  acknowledged: boolean;
  when: string;
  host: string;
  reason: string;
  score: string;
  process: string;
  note: string | null;
  selected: boolean;
}

export interface ProgramRow {
  path: string;
  name: string;
  hosts: string;
  conns: string;
  sent: string;
  new_hosts: string;
  has_new: boolean;
  last: string;
  selected: boolean;
}

export interface SwitchRow {
  key: string;
  label: string;
  values: string[];
  current: string;
  kind: "control" | "view";
  call: string;
}

export interface Chart {
  window: string;
  sparkline: string;
  /** Connections per bucket, oldest first. */
  values: number[];
  total: string;
}

export interface HostDetail {
  name: string;
  found: boolean;
  conns: string;
  requests: string;
  sent: string;
  security: string;
  on_list: boolean;
  unresolved: boolean;
  first_seen: string;
  last_seen: string;
  programs: string[];
  chart: Chart | null;
  alerts: AlertRow[];
  hint: string;
}

export interface Kpi {
  label: string;
  value: string;
  tone: string;
}

export interface CardRow {
  label: string;
  value: string;
  tone: string;
}

export interface Condition {
  id: string;
  detail: string;
  since: string;
}

export interface HostsPage {
  page: "hosts";
  rows: (HostRow | null)[];
  first: number;
  selected: number;
  total: number | null;
  sort: string;
  filter: string;
  process: string | null;
  search: string | null;
  editing: string | null;
  names: string;
  empty: string | null;
  footer: string;
  /** The open host: a drawer beside the list. */
  detail: HostDetail | null;
}

export interface OverviewPage {
  page: "overview";
  kpis: Kpi[];
  chart: Chart | null;
  busiest: HostRow[];
  latest_alerts: AlertRow[];
  daemon: CardRow[];
  first_launch: string | null;
}

export interface ModulePage {
  page: "module";
  id: string;
  found: boolean;
  version: number;
  enabled: boolean;
  state: string;
  health: string;
  failed: boolean;
  over_budget: string;
  drops: string;
  details: [string, string][];
  conditions: Condition[];
  hint: string;
}

export interface SettingsPage {
  page: "settings";
  available: boolean;
  path: string;
  loaded: string;
  toml: string;
  mode: string;
  run_state: string;
  daemon_version: string;
  api_version: number;
  control: string | null;
}

export type PageView =
  | { page: "keys"; pages: [string, string][]; keys: [string, string][]; switches: SwitchRow[] }
  | OverviewPage
  | HostsPage
  | ({ page: "host_detail" } & HostDetail)
  | {
      page: "alerts";
      rows: AlertRow[];
      selected: number | null;
      open: number;
      acknowledged: number;
      total: number;
      empty: string | null;
      footer: string;
    }
  | {
      page: "programs";
      rows: ProgramRow[];
      selected: number | null;
      total: number | null;
      loading: boolean;
      empty: string | null;
      footer: string;
    }
  | ModulePage
  | SettingsPage;

/** The tray popover and icon. */
export interface Tray {
  state: "recording" | "hibernating" | "degraded" | "unreachable";
  label: string;
  mode: string;
  connections: string;
  open_alerts: number;
  /** Host and reason of the newest open alert. */
  latest: [string, string] | null;
  hibernating: boolean;
  detail: string | null;
}

export interface Screen {
  summary: Summary | null;
  tabs: Tab[];
  page: PageView;
  banners: Banner[];
  status_bar: StatusBar;
  key_line: { items: KeyItem[] };
  tray: Tray;
}

/** What the Settings page shows besides the view models (the app's own `app_info`). */
export interface AppInfo {
  version: string;
  autostart: boolean | null;
}
