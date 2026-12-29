// The view models of `scribe-ui-core` (crates/ui-core/src/view.rs) as the Tauri commands return
// them: plain JSON, strings already formatted. The front end only draws these.

export type Section = "main" | "modules" | "more";
export type Tone = "countdown" | "ok" | "info" | "warn" | "error" | "critical" | "quiet";
export type Level = "ok" | "info" | "warn" | "error";
/** A summary item against its limit (ui-spec 2.6 item 5). */
export type Severity = "normal" | "warning" | "error";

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
  /** New flows per second over the last polls (sparkline), and its values in tenths. */
  new_trend: string;
  new_trend_values: number[];
  payloads_per_s: string;
  dns_per_s: string;
  dropped: string;
  dropped_critical: boolean;
  dropped_tone: Severity;
  quic_held: string;
  quic_tone: Severity;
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
  tone: Severity;
}

export interface Sink {
  name: string;
  kind: string;
  health: string;
  detail: string;
  critical: boolean;
  tone: Severity;
  spooled: string | null;
}

export interface ModuleChip {
  id: string;
  state: string;
  critical: boolean;
  tone: Severity;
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
  /** `1` … `9`, `0`; empty for pages past the tenth. */
  key: string;
  label: string;
  active: boolean;
  /** A module that is off: listed dimmed, its page can turn it on. */
  off: boolean;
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
  /** An action on marked rows waiting for its one confirmation. */
  confirm: string | null;
  /** The question wants one of its own keys (a mode, how long to mute): Enter is no answer. */
  choice: boolean;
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

/** A list column's header (ui-spec 2.6 item 4). */
export interface Column {
  id: string;
  label: string;
  /** The sort value a click on it sets; null: not sortable. */
  sort: string | null;
  sorted: "asc" | "desc" | null;
  numeric: boolean;
}

export interface HostRow {
  index: number;
  name: string;
  conns: string;
  conns_rate: string;
  requests: string;
  sent: string;
  sent_rate: string;
  trend: string;
  trend_values: number[];
  /** Connections in each of the last 24 hours and their shades (0–6); empty: show the trend. */
  day_values: number[];
  day: number[];
  active: boolean;
  marked: boolean;
  last: string;
  types: string;
  security: string;
  flags: string[];
  plaintext: boolean;
  new: boolean;
  alerted: boolean;
  selected: boolean;
  /** 0 for a row of the list, 1 for a host under an open domain or program (2.6 items 8–9). */
  depth: number;
  /** A domain's row (`g`): how many hosts it folds; null for a host. */
  group: number | null;
  /** A domain whose hosts are listed under it. */
  open: boolean;
  /** In a column set other than traffic (`v`): the cells after the name, one per column. */
  cells: string[];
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
  marked: boolean;
  /** Muted: how much longer (`23h`). */
  muted: string | null;
}

/** Everything known about one alert, in reading order. */
export interface AlertDetail {
  id: number;
  title: string;
  reason: string;
  reason_title: string;
  reason_text: string;
  state: "open" | "acknowledged" | "muted";
  facts: AlertFact[];
}

export interface AlertFact {
  label: string;
  /** Times are in UTC here; `ts_ms` has the moment. */
  value: string;
  ts_ms: number | null;
  /** A path, an address or a URL. */
  code: boolean;
}

/** One answer to "mute for how long?", by the key it stands for. */
export interface MuteChoice {
  key: string;
  label: string;
}

export interface ProgramRow {
  /** Its row on the page, a program's open hosts counted in: what a click sends. */
  index: number;
  path: string;
  name: string;
  hosts: string;
  conns: string;
  conns_rate: string;
  sent: string;
  sent_rate: string;
  trend: string;
  trend_values: number[];
  /** Connections in each of the last 24 hours and their shades (0–6); empty: show the trend. */
  day_values: number[];
  day: number[];
  active: boolean;
  new_hosts: string;
  has_new: boolean;
  last: string;
  selected: boolean;
  /** Its hosts are listed under it (→, 2.6 item 8). */
  open: boolean;
  /** Those hosts (each host's totals over every program), depth 1. */
  tree: HostRow[];
  tree_loading: boolean;
  /** `+12 more · Enter: all of them`. */
  tree_more: string | null;
  /** In a column set other than traffic (`v`): the cells after the name, one per column. */
  cells: string[];
}

/** The host and program columns (`v`, ui-spec 2.6 item 10). */
export type ColumnSet = "traffic" | "security" | "quality";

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
  types: string[];
  security: string;
  on_list: boolean;
  unresolved: boolean;
  first_seen: string;
  last_seen: string;
  programs: string[];
  chart: Chart | null;
  alerts: AlertRow[];
  hint: string;
  /** This scribed has keep rules. */
  can_keep: boolean;
  /** The rule keeping exactly this host. */
  kept: Kept | null;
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

/** A filter button above a list: a click sends its id; `keys` are the terminal's keys for it. */
export interface FilterButton {
  id: string;
  label: string;
  on: boolean;
  keys: string;
  /** While it is on: the id its ✕ sends to turn it off; null for All and Any type. */
  clear: string | null;
}

/** The chart above the host and program lists: all connections per hour, the selected row's part. */
export interface ListChart {
  values: number[];
  total: string;
  /** The selected row; empty until its hours are read. */
  name: string;
  row_values: number[];
  row_total: string;
}

export interface HostsPage {
  page: "hosts";
  /** The trend column holds 24-hour strips, not the last refreshes' trend. */
  day: boolean;
  chart: ListChart | null;
  types: FilterButton[];
  filters: FilterButton[];
  columns: Column[];
  per_second: boolean;
  active_only: boolean;
  /** Folded by domain (`g`, 2.6 item 9). */
  domains: boolean;
  column_set: ColumnSet;
  marked: number;
  following: string | null;
  rows: (HostRow | null)[];
  first: number;
  selected: number;
  total: number | null;
  sort: string;
  filter: string;
  process: string | null;
  /** Opened from a program, one of its hosts or an alert: Backspace goes back to `back_to`. */
  back: boolean;
  back_to: string;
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
  /** What the module is for (its manifest). */
  description: string;
}

/** kperf's page (phase 16 step 6): the summary and sections beside their live view. */
export interface KperfPage {
  page: "kperf";
  found: boolean;
  version: number;
  state: string;
  health: string;
  failed: boolean;
  /** `interval 1m · summary logged · …`. */
  facts: string;
  /** The running capture in words; null when none runs. */
  capture: string | null;
  /** The summary row, then one per section. */
  sections: KperfSection[];
  selected: number;
  panel: KperfPanel;
  conditions: Condition[];
  captures: CaptureRow[];
  hint: string;
  /** Built into this scribed (on or off). */
  built: boolean;
  /** On: in `[modules] enabled`. */
  enabled: boolean;
  description: string;
}

export interface KperfSection {
  index: number;
  id: string;
  label: string;
  /** `log`, `demand`, `off`; `—` when not reported; empty for the summary row. */
  mode: string;
  /** `log`, `live`, `off` (empty for the summary row). */
  tag: string;
  selected: boolean;
}

export interface KperfPanel {
  summary: boolean;
  title: string;
  how: string;
  groups: KperfGroup[];
  notes: string[];
  empty: string | null;
  at: string;
  /** How far the values are in, while some are still to come. */
  loading: { percent: number; text: string } | null;
}

/** Values that belong together, on one kind of scale. */
export interface KperfGroup {
  id: string;
  title: string;
  note: string;
  kind: "meters" | "times" | "rates" | "errors" | "facts" | "table" | "spans";
  /** A table's or spans' header, the row's name first; empty for the others. */
  columns: string[];
  /** What each column's values are, for its tooltip. */
  columns_about: string[];
  items: KperfItem[];
}

export interface KperfItem {
  label: string;
  /** What the value is, for its label's tooltip. */
  about: string;
  value: string;
  cells: string[];
  missing: boolean;
  /** Thousandths of the scale: a bar's end or a point; a span's end of the bar. */
  at: number | null;
  /** Where a span's bar starts, and where its line to the longest time ends. */
  from: number | null;
  end: number | null;
  limit_at: number | null;
  /** `limit 40%`; empty without one. */
  limit: string;
  over: boolean;
  trend: string;
  trend_values: number[];
}

export interface CaptureRow {
  id: string;
  state: string;
  running: boolean;
  sections: string;
  step: string;
  window: string;
  started: string;
  rows: string;
}

export interface SettingsPage {
  page: "settings";
  available: boolean;
  path: string;
  loaded: string;
  toml: string;
  mode: string;
  /** The mode in scribe.toml; empty until the config is read. */
  mode_file: string;
  /** Picked while scribed ran: stays after a restart until scribe.toml's mode changes. */
  mode_picked: boolean;
  run_state: string;
  daemon_version: string;
  api_version: number;
  control: string | null;
  /** The capture adapters; empty when this scribed or its sensor lists none. */
  interfaces: AdapterRow[];
  /** The adapters chosen; empty: every connected one. */
  chosen: string[];
  /** config, scribed, auto, or empty when unknown. */
  interfaces_source: string;
  /** scribe.toml can be edited here (scribed gave its file). */
  editable: boolean;
  /** What may be changed here and what only in the file with scribed stopped. */
  edit_note: string;
  /** The editor while it is open. */
  editor: ConfigEditor | null;
  /** The history card; null until read or with an older scribed. */
  history: HistoryCard | null;
}

/** Settings' history card: sizes, periods, keep rules and the cleanup being prepared. */
export interface HistoryCard {
  rows: CardRow[];
  /** id 0: the rule stands in scribe.toml. */
  rules: { id: number; text: string; time: string }[];
  /** The types a rule can name: id and label. */
  types: [string, string][];
  cleanup: CleanupView | null;
}

/** A cleanup of the history or of alerts before its second yes. */
export interface CleanupView {
  alerts: boolean;
  older_than_s: number;
  include_kept: boolean;
  ready: boolean;
  any: boolean;
  text: string;
}

/** What a keep rule picks; every part given must match. */
export interface RecordFilter {
  program?: string;
  host?: string;
  port?: number;
  address?: string;
  conn_type?: string;
  alerted?: boolean;
  new_host?: boolean;
}

/** The rule keeping one host's or program's history. */
export interface Kept {
  id: number;
  time: string;
}

/** Settings' config editor (ui-spec 2.7). */
export interface ConfigEditor {
  /** The text so far, secrets as `<set>`. */
  text: string;
  checked: boolean;
  ok: boolean;
  problems: ConfigProblem[];
  locked: string[];
  stale: boolean;
  summary: string;
}

export interface ConfigProblem {
  /** From 1; 0 when it has no position. */
  line: number;
  column: number;
  message: string;
}

/** The Doctor page (ui-spec 2.8): what might be wrong and what to do. */
export interface DoctorPage {
  page: "doctor";
  items: DoctorItem[];
  problems: number;
}

export interface DoctorItem {
  tone: "error" | "warn" | "info" | "ok";
  title: string;
  detail: string;
  fix: string;
}

/** A capture adapter on the Settings page. */
export interface AdapterRow {
  name: string;
  label: string;
  addresses: string;
  connected: boolean;
  captured: boolean;
}

export type PageView =
  | { page: "keys"; pages: [string, string][]; keys: [string, string][]; switches: SwitchRow[] }
  | OverviewPage
  | DoctorPage
  | HostsPage
  | ({ page: "host_detail" } & HostDetail)
  | {
      page: "alerts";
      filters: FilterButton[];
      rows: AlertRow[];
      selected: number | null;
      open: number;
      acknowledged: number;
      total: number;
      marked: number;
      empty: string | null;
      footer: string;
      /** The mute question is open: its answers. */
      muting: MuteChoice[];
      can_clean_up: boolean;
      cleanup: CleanupView | null;
      /** The selected alert's details, while they are open. */
      detail: AlertDetail | null;
    }
  | {
      page: "programs";
      /** Opened from an alert: Backspace goes back to Alerts. */
      back: boolean;
      /** The trend column holds 24-hour strips, not the last refreshes' trend. */
      day: boolean;
      chart: ListChart | null;
      filters: FilterButton[];
      columns: Column[];
      column_set: ColumnSet;
      per_second: boolean;
      active_only: boolean;
      following: string | null;
      search: string | null;
      /** The search being typed (`/`). */
      editing: string | null;
  /** As the host details', for the selected program. */
  can_keep: boolean;
  kept: Kept | null;
      rows: ProgramRow[];
      selected: number | null;
      total: number | null;
      loading: boolean;
      empty: string | null;
      footer: string;
    }
  | ModulePage
  | KperfPage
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
  /** "Loading programs…" while a page just opened waits for scribed's first answer. */
  loading: string | null;
}

/** What the Settings page shows besides the view models (the app's own `app_info`). */
export interface AppInfo {
  version: string;
  autostart: boolean | null;
}

/** What the pages can ask of the app besides keys and rows. */
export interface Actions {
  editConfig(): void;
  configText(text: string): void;
  cancelConfig(): void;
  saveConfig(): void;
  previewCleanup(alerts: boolean, olderThanS: number, includeKept: boolean): void;
  cleanUp(): void;
  cancelCleanup(): void;
  addKeepRule(filter: RecordFilter, forS: number): void;
  removeKeepRule(id: number): void;
  keepHistory(): void;
  setModule(id: string, on: boolean): void;
  clearSearch(): void;
  clearProcess(): void;
  openTab(index: number): void;
  markAlert(id: number): void;
}
