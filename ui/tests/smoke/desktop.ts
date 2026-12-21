// Smoke test of the built desktop app (ui-spec 7, phase 16 step 7): `scribe-desktop` against
// `scribe-mock-api` (scenario typical), driven through `tauri-driver` over plain WebDriver
// (fetch, no client library). It opens, lists the hosts, and applies a view switch (`d`: per
// second). Linux (WebKitWebDriver) and Windows (msedgedriver) in the UI tests workflow; macOS has
// no WebDriver for its web view, so there the app is checked by hand.
//
//   APP=<scribe-desktop> MOCK_API=<scribe-mock-api> [TAURI_DRIVER=tauri-driver]
//   [NATIVE_DRIVER=<msedgedriver.exe>] [SMOKE_OUT=<dir>] node tests/smoke/desktop.ts
//
// On a failure it writes the page (screenshot.png, page.html) to SMOKE_OUT, if set.
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const need = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set`);
  return v;
};
const APP = need("APP");
const MOCK_API = need("MOCK_API");
const DRIVER = process.env.TAURI_DRIVER ?? "tauri-driver";
const PORT = 4444;
const BASE = `http://127.0.0.1:${PORT}`;
const ELEMENT = "element-6066-11e4-a52e-4f735466cecf";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const children: ChildProcess[] = [];
const dir = mkdtempSync(join(tmpdir(), "scribe-smoke-"));
const socket = process.platform === "win32" ? `\\\\.\\pipe\\scribe-smoke-${process.pid}` : join(dir, "api.sock");

function start(cmd: string, args: string[], env: NodeJS.ProcessEnv = process.env): ChildProcess {
  const child = spawn(cmd, args, { env, stdio: ["ignore", "inherit", "inherit"] });
  child.on("error", (e) => {
    console.error(`${cmd}: ${e.message}`);
    process.exitCode = 1;
  });
  children.push(child);
  return child;
}

async function wd(method: string, path: string, body?: unknown): Promise<any> {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json: any = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${JSON.stringify(json.value ?? json)}`);
  return json.value;
}

/** Retries `f` until it returns something truthy or `ms` pass. */
async function until<T>(what: string, f: () => Promise<T | null | undefined | false>, ms = 30_000): Promise<T> {
  const end = Date.now() + ms;
  let last: unknown = null;
  while (Date.now() < end) {
    try {
      const v = await f();
      if (v) return v;
    } catch (e) {
      last = e;
    }
    await sleep(250);
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${last}` : ""}`);
}

async function main() {
  start(MOCK_API, ["typical", socket]);
  const driverArgs = ["--port", String(PORT)];
  if (process.env.NATIVE_DRIVER) driverArgs.push("--native-driver", process.env.NATIVE_DRIVER);
  // The app reads SCRIBE_SOCKET when it has no --socket; tauri-driver passes its environment on.
  start(DRIVER, driverArgs, { ...process.env, SCRIBE_SOCKET: socket });
  await until("tauri-driver", () => fetch(`${BASE}/status`).then((r) => r.ok));

  const session = await until("a session", () =>
    wd("POST", "/session", {
      // One argument: msedgedriver treats each as a Chromium switch (adds "--", reorders them).
      capabilities: { alwaysMatch: { "tauri:options": { application: APP, args: [`--socket=${socket}`] } } },
    }),
  );
  const id: string = session.sessionId;
  const s = (p: string) => `/session/${id}${p}`;
  const find = async (css: string): Promise<string[]> =>
    ((await wd("POST", s("/elements"), { using: "css selector", value: css })) as Record<string, string>[]).map((e) => e[ELEMENT]);
  const text = (el: string): Promise<string> => wd("GET", s(`/element/${el}/text`));
  // The text of every match, read in the page: WebKitWebDriver's element text leaves out the plain
  // text of table cells (it returned only the rows' badges), msedgedriver's doesn't.
  const texts = (css: string): Promise<string[]> =>
    wd("POST", s("/execute/sync"), {
      script: "return Array.from(document.querySelectorAll(arguments[0]), (e) => e.textContent.trim());",
      args: [css],
    });
  try {
    // Opens: connected to the mock, the navigation drawn.
    await until("connected", async () => {
      const [bar] = await find('[role="status"] .conn');
      return bar && (await text(bar)).startsWith("connected");
    });
    const hostsTab = await until("the Hosts tab", async () => {
      for (const b of await find('nav[aria-label="Pages"] button')) if ((await text(b)).includes("Hosts")) return b;
      return null;
    });
    await wd("POST", s(`/element/${hostsTab}/click`), {});

    // Shows hosts: the mock's host rows.
    let seen: string[] = [];
    await until("host rows", async () => {
      seen = await texts('section[aria-label="Hosts"] tbody tr');
      return seen.some((n) => n.includes("api.example.com")) && seen;
    }).catch((e) => {
      throw new Error(`${e instanceof Error ? e.message : e} (last rows: ${JSON.stringify(seen.slice(0, 5))})`);
    });

    // Applies a view switch: d (per second), Enter applies it now.
    for (const key of ["d", "\uE007"]) {
      await wd("POST", s("/actions"), {
        actions: [{ type: "key", id: "keyboard", actions: [{ type: "keyDown", value: key }, { type: "keyUp", value: key }] }],
      });
      await sleep(300);
    }
    await until("conns/s in the header", async () => {
      const heads = await texts('section[aria-label="Hosts"] thead th');
      return heads.some((h) => h.startsWith("Conns/s")) && heads;
    });
    console.log("desktop smoke: opened, hosts listed, per-second switch applied");
  } catch (e) {
    await dump(s).catch((d) => console.error(`desktop smoke: the page was not saved: ${d}`));
    throw e;
  } finally {
    await wd("DELETE", s("")).catch(() => {});
  }
}

/** Saves what the app shows (screenshot, page source) to SMOKE_OUT. */
async function dump(s: (p: string) => string) {
  const out = process.env.SMOKE_OUT;
  if (!out) return;
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "screenshot.png"), Buffer.from(await wd("GET", s("/screenshot")), "base64"));
  writeFileSync(join(out, "page.html"), await wd("GET", s("/source")));
  console.error(`desktop smoke: the page is in ${out}`);
}

main()
  .catch((e) => {
    console.error(`desktop smoke failed: ${e instanceof Error ? e.message : e}`);
    process.exitCode = 1;
  })
  .finally(() => {
    for (const c of children) c.kill();
    rmSync(dir, { recursive: true, force: true });
  });
