// What the labels outside kperf's page mean, for their tooltips (tip.ts). kperf's come with its
// view model.

/** The columns of the host and program lists, by the column's id. */
export const COLUMNS: Record<string, string> = {
  name: "The host as its name was seen (TLS, HTTP or DNS), else its address.",
  program: "The program that opened the connections.",
  hosts: "How many different hosts the program connected to.",
  type: "What the connections are for, most common first. A ? marks a guess from the port, when the content did not show it.",
  conns: "Connections since recording started; per second while rates are shown.",
  sent: "Bytes sent since recording started; per second while rates are shown.",
  new: "Hosts of this program that are not on the baseline.",
  last: "How long ago the latest connection was.",
  security: "How the connections are protected: TLS, or plain when anyone on the way can read them.",
  ech: "Whether the host's name was hidden with Encrypted Client Hello.",
  score: "How unusual the host looks, from 0 to 100; caution mode alerts from its threshold on.",
  handshake: "Time until new TCP connections were answered.",
  rtt: "Round-trip time of open TCP connections, as the kernel measures it.",
  retrans: "TCP segments that had to be sent again.",
  trend: "Connections in each of the last 24 hours, or the last refreshes while rates are shown.",
  flags: "new: not on the baseline. alert: has an open alert.",
  when: "When the alert was raised.",
  host: "The host the alert is about.",
  reason: "Why the connection was reported.",
  process: "The program that opened the connection.",
};

/** The Overview's figures and the daemon card's rows, by label. */
export const OVERVIEW: Record<string, string> = {
  Connections: "Every outgoing connection recorded since scribed started recording.",
  "Per second": "New connections per second now.",
  Hosts: "Different hosts this computer connected to.",
  "New hosts": "Hosts that are not on the baseline.",
  "Open alerts": "Alerts nobody acknowledged yet.",
  State: "Whether scribed is recording, paused or hibernating.",
  Mode: "learn records and never alerts; caution alerts on unusual hosts and plaintext; alert on every host not on the baseline.",
  Sensor: "What scribed captures connections with.",
  Up: "How long scribed has been running.",
  Version: "The version of the running scribed.",
};

/** The facts in the host details, by label. */
export const HOST: Record<string, string> = {
  Connections: "Connections to this host since it was first seen.",
  Requests: "HTTP requests seen to this host (only unencrypted ones can be counted).",
  Sent: "Bytes sent to this host.",
  "First seen": "When the first connection to this host was recorded.",
  "Last seen": "When the latest connection to this host was recorded.",
};
