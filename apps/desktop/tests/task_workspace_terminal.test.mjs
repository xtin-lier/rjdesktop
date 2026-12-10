import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { build } from "esbuild";

const DESKTOP_ROOT = path.resolve(import.meta.dirname, "..");

function createMiniDom() {
  const listeners = new WeakMap();

  class FakeNode {
    constructor(nodeType, nodeName) {
      this.nodeType = nodeType;
      this.nodeName = nodeName;
      this.childNodes = [];
      this.parentNode = null;
      this.ownerDocument = null;
    }
    get firstChild() {
      return this.childNodes[0] ?? null;
    }
    get lastChild() {
      return this.childNodes[this.childNodes.length - 1] ?? null;
    }
    get nextSibling() {
      if (!this.parentNode) return null;
      const idx = this.parentNode.childNodes.indexOf(this);
      return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
    }
    get previousSibling() {
      if (!this.parentNode) return null;
      const idx = this.parentNode.childNodes.indexOf(this);
      return idx > 0 ? (this.parentNode.childNodes[idx - 1] ?? null) : null;
    }
    appendChild(child) {
      return this.insertBefore(child, null);
    }
    insertBefore(child, ref) {
      if (child.parentNode) child.parentNode.removeChild(child);
      if (child.nodeType === 11) {
        for (const item of [...child.childNodes]) this.insertBefore(item, ref);
        return child;
      }
      child.parentNode = this;
      child.ownerDocument = this.ownerDocument;
      if (!ref) {
        this.childNodes.push(child);
      } else {
        const idx = this.childNodes.indexOf(ref);
        if (idx === -1) this.childNodes.push(child);
        else this.childNodes.splice(idx, 0, child);
      }
      return child;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx !== -1) {
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
      }
      return child;
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    addEventListener(type, fn, options) {
      const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
      let map = listeners.get(this);
      if (!map) {
        map = new Map();
        listeners.set(this, map);
      }
      const key = `${type}:${capture ? "cap" : "bub"}`;
      const list = map.get(key) ?? [];
      if (!list.includes(fn)) list.push(fn);
      map.set(key, list);
    }
    removeEventListener(type, fn, options) {
      const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
      const map = listeners.get(this);
      if (!map) return;
      const key = `${type}:${capture ? "cap" : "bub"}`;
      const list = map.get(key);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    }
    dispatchEvent(event) {
      event.target = event.target ?? this;
      event.srcElement = event.target;
      const pathNodes = [];
      let cur = this;
      while (cur) {
        pathNodes.push(cur);
        cur = cur.parentNode;
      }
      for (let i = pathNodes.length - 1; i >= 0; i -= 1) {
        if (event._stopped) break;
        event.currentTarget = pathNodes[i];
        event.eventPhase = pathNodes[i] === event.target ? 2 : 1;
        const map = listeners.get(pathNodes[i]);
        const list = map?.get(`${event.type}:cap`) ?? [];
        for (const fn of [...list]) fn.call(pathNodes[i], event);
      }
      for (let i = 0; i < pathNodes.length; i += 1) {
        if (event._stopped) break;
        event.currentTarget = pathNodes[i];
        event.eventPhase = pathNodes[i] === event.target ? 2 : 3;
        const map = listeners.get(pathNodes[i]);
        const list = map?.get(`${event.type}:bub`) ?? [];
        for (const fn of [...list]) fn.call(pathNodes[i], event);
      }
      return !event.defaultPrevented;
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1, tagName.toUpperCase());
      this.tagName = this.nodeName;
      this.namespaceURI = "http://www.w3.org/1999/xhtml";
      this.attributes = new Map();
      this.style = {};
      this.dataset = {};
      this._value = "";
      this.checked = false;
      this.disabled = false;
      this.type = "";
      this.className = "";
    }
    get value() {
      return this._value;
    }
    set value(v) {
      this._value = v == null ? "" : String(v);
    }
    get textContent() {
      return this.childNodes.map((c) => c.textContent ?? "").join("");
    }
    set textContent(v) {
      this.childNodes = [];
      if (v != null && String(v) !== "") {
        const t = new FakeText(String(v));
        t.ownerDocument = this.ownerDocument;
        this.appendChild(t);
      }
    }
    setAttribute(k, v) {
      const s = String(v);
      this.attributes.set(k, s);
      if (k === "class") this.className = s;
      if (k === "type") this.type = s;
      if (k === "value") this._value = s;
      if (k === "disabled") this.disabled = true;
    }
    getAttribute(k) {
      if (k === "class") return this.className;
      return this.attributes.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attributes.delete(k);
      if (k === "class") this.className = "";
      if (k === "disabled") this.disabled = false;
    }
    hasAttribute(k) {
      return this.attributes.has(k);
    }
    focus() {}
    scrollTo() {}
  }

  class FakeText extends FakeNode {
    constructor(text) {
      super(3, "#text");
      this._data = String(text);
    }
    get nodeValue() {
      return this._data;
    }
    set nodeValue(v) {
      this._data = String(v);
    }
    get data() {
      return this._data;
    }
    set data(v) {
      this._data = String(v);
    }
    get textContent() {
      return this._data;
    }
    set textContent(v) {
      this._data = String(v);
    }
  }

  class FakeComment extends FakeNode {
    constructor(text) {
      super(8, "#comment");
      this.data = String(text);
    }
  }

  class FakeDocument extends FakeNode {
    constructor() {
      super(9, "#document");
      this.ownerDocument = this;
      this.documentElement = new FakeElement("html");
      this.documentElement.ownerDocument = this;
      this.body = new FakeElement("body");
      this.body.ownerDocument = this;
      this.documentElement.appendChild(this.body);
      this.appendChild(this.documentElement);
    }
    createElement(tag) {
      const el = new FakeElement(tag);
      el.ownerDocument = this;
      return el;
    }
    createElementNS(_ns, tag) {
      return this.createElement(tag);
    }
    createTextNode(text) {
      const t = new FakeText(text);
      t.ownerDocument = this;
      return t;
    }
    createComment(text) {
      const c = new FakeComment(text);
      c.ownerDocument = this;
      return c;
    }
    createDocumentFragment() {
      const f = new FakeNode(11, "#document-fragment");
      f.ownerDocument = this;
      return f;
    }
    createEvent() {
      return {
        type: "",
        bubbles: true,
        cancelable: true,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopPropagation() {
          this._stopped = true;
        },
        initEvent(t, b, c) {
          this.type = t;
          this.bubbles = b;
          this.cancelable = c;
        },
      };
    }
  }

  const document = new FakeDocument();
  const window = {
    document,
    navigator: { userAgent: "node" },
    HTMLElement: FakeElement,
    Element: FakeElement,
    Node: FakeNode,
    HTMLInputElement: FakeElement,
    HTMLTextAreaElement: FakeElement,
    HTMLSelectElement: FakeElement,
    HTMLIFrameElement: FakeElement,
    SVGElement: FakeElement,
    addEventListener() {},
    removeEventListener() {},
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    getComputedStyle() {
      return { getPropertyValue: () => "" };
    },
  };
  document.defaultView = window;

  return { document, window };
}

function findElements(root, predicate) {
  const out = [];
  function walk(node) {
    if (node.nodeType === 1 && predicate(node)) out.push(node);
    for (const c of node.childNodes ?? []) walk(c);
  }
  walk(root);
  return out;
}

async function flushTicks(n = 5) {
  for (let i = 0; i < n; i += 1) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

let cachedBundleDir = null;
async function loadModules() {
  if (!cachedBundleDir) {
    cachedBundleDir = fs.mkdtempSync(path.join(DESKTOP_ROOT, "tests", ".tmp-tw-bundle-"));
    const tauriStubPlugin = {
      name: "tauri-stub",
      setup(buildObj) {
        buildObj.onResolve({ filter: /^@tauri-apps\/api\// }, (args) => ({
          path: args.path,
          namespace: "tauri-stub",
        }));
        buildObj.onLoad({ filter: /.*/, namespace: "tauri-stub" }, (args) => {
          if (args.path === "@tauri-apps/api/core") {
            return {
              contents: `export async function invoke(cmd, payload) {
                return globalThis.__TAURI_INVOKE_MOCK__(cmd, payload);
              }`,
              loader: "js",
            };
          }
          return {
            contents: `export async function listen() { return () => {}; }`,
            loader: "js",
          };
        });
      },
    };
    await build({
      entryPoints: [
        path.join(DESKTOP_ROOT, "src/components/TaskWorkspace.tsx"),
        path.join(DESKTOP_ROOT, "src/utils/formatters.ts"),
      ],
      bundle: true,
      format: "esm",
      platform: "neutral",
      mainFields: ["module", "main"],
      jsx: "automatic",
      outdir: cachedBundleDir,
      outExtension: { ".js": ".mjs" },
      plugins: [tauriStubPlugin],
      define: {
        "import.meta.env": JSON.stringify({ DEV: false, PROD: true }),
      },
      external: ["react", "react-dom", "react-dom/client", "react/jsx-runtime"],
    });
  }
  const tw = await import(pathToFileURL(path.join(cachedBundleDir, "components/TaskWorkspace.mjs")).href);
  const fmt = await import(pathToFileURL(path.join(cachedBundleDir, "utils/formatters.mjs")).href);
  return { tw, fmt };
}

test.after(() => {
  if (cachedBundleDir && fs.existsSync(cachedBundleDir)) {
    fs.rmSync(cachedBundleDir, { recursive: true, force: true });
  }
});

function makeSession(state) {
  return {
    task_id: `task-${state}`,
    project_id: "proj-1",
    mode: "research",
    title: "测试任务",
    title_auto: true,
    title_edited: false,
    state,
    created_at: "2026-12-09T08:00:00Z",
    updated_at: "2026-12-09T08:00:00Z",
    active_run_id: null,
    mode_config_session: {
      task_id: `task-${state}`,
      project_id: "proj-1",
      mode: "research",
      latest_revision: "mc-1",
      frozen_revision: "mc-1",
    },
    participants: [
      {
        role_id: "r-researcher",
        role_version_id: "rv-1",
        role_name: "研究员",
        cli: "hermes",
        model_id: "doubao-pro-32k",
        position: "primary",
        optional: false,
        available: true,
        unavailable_reason: null,
        model_supports_vision: false,
        role_requires_vision: false,
        effective_capabilities: {
          compatible: true,
          unsandboxed_shell_notice: null,
        },
      },
    ],
    diversity_warnings: [],
    approval_mode: "auto",
    approval_options: [
      { mode: "manual", selectable: true, disabled_reason: null },
      { mode: "auto", selectable: true, disabled_reason: null },
    ],
    approval_warning: null,
    always_confirm_actions: ["推送远端代码"],
    permission_prompts: [],
    staged_attachments: [],
    timeline: [],
    project_materials: [],
    project_artifacts: [],
    project_knowledge_hits: [],
    cached_links: [],
    pinned_knowledge_snapshot_id: null,
    mention_items: [],
    slash_commands: [],
    workflow: null,
    run_traces: [],
    artifacts: [],
    browser_sessions: [],
    last_error_message: null,
    has_local_code: false,
    write_lock_held: false,
  };
}

test("formatters identify terminal task states and return Chinese hints", async () => {
  const { fmt } = await loadModules();
  assert.equal(fmt.getTaskStateMeta("outcome_unknown").label, "结果待确认");
  for (const st of ["cancelled", "succeeded", "failed", "outcome_unknown"]) {
    assert.equal(fmt.isTerminalTaskState(st), true);
    const hint = fmt.getTerminalTaskComposerHint(st);
    assert.ok(hint && !hint.includes(st), `hint for ${st} leaked raw state: ${hint}`);
  }
  assert.match(fmt.getTerminalTaskComposerHint("outcome_unknown"), /结果待确认/);
  for (const st of ["draft", "waiting_user", "running"]) {
    assert.equal(fmt.isTerminalTaskState(st), false);
    assert.equal(fmt.getTerminalTaskComposerHint(st), null);
  }
});

test("TaskWorkspace disables composer on cancelled task without optimistic insert, and uses userDisplayName on active task", async () => {
  const { document, window } = createMiniDom();
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevHTMLElement = globalThis.HTMLElement;
  const prevAct = globalThis.IS_REACT_ACT_ENVIRONMENT;
  const prevInvoke = globalThis.__TAURI_INVOKE_MOCK__;

  globalThis.window = window;
  globalThis.document = document;
  globalThis.HTMLElement = window.HTMLElement;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  try {
    const React = await import("react");
    const { act } = React;
    const { createRoot } = await import("react-dom/client");
    const { tw } = await loadModules();
    const { TaskWorkspace } = tw;

    const cancelledSession = makeSession("cancelled");
    const activeSession = makeSession("waiting_user");
    const invokeCalls = [];
    let resolveSend;
    const sendPromise = new Promise((r) => {
      resolveSend = r;
    });

    globalThis.__TAURI_INVOKE_MOCK__ = async (cmd, payload) => {
      invokeCalls.push({ cmd, payload });
      if (cmd === "list_task_sessions") {
        return [cancelledSession, activeSession];
      }
      if (cmd === "list_browser_sessions") {
        return [];
      }
      if (cmd === "send_task_message") {
        return sendPromise;
      }
      return null;
    };

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    function Harness() {
      const [sessions, setSessions] = React.useState([cancelledSession, activeSession]);
      const [selectedId, setSelectedId] = React.useState(cancelledSession.task_id);
      const [errorMsg, setErrorMsg] = React.useState(null);
      return React.createElement(
        "div",
        null,
        React.createElement("div", { "data-err": errorMsg ?? "" }),
        React.createElement(
          "button",
          {
            type: "button",
            "data-switch": "active",
            onClick: () => setSelectedId(activeSession.task_id),
          },
          "switch",
        ),
        React.createElement(TaskWorkspace, {
          activeProject: null,
          localProject: {
            project_id: "proj-1",
            name: "测试项目",
            workspace_dir: "/tmp/ws",
          },
          userDisplayName: "Demo User",
          busy: false,
          setBusy: () => {},
          setErrorMsg,
          shellSidebarManaged: true,
          externalSessions: sessions,
          setExternalSessions: setSessions,
          externalSelectedTaskId: selectedId,
          setExternalSelectedTaskId: setSelectedId,
        }),
      );
    }

    await act(async () => {
      root.render(React.createElement(Harness));
      await flushTicks(8);
    });

    // 1. On cancelled task: textarea and send button must be disabled, Chinese hint shown, no optimistic event.
    const textareas1 = findElements(container, (el) => el.tagName === "TEXTAREA");
    assert.equal(textareas1.length, 1);
    assert.equal(textareas1[0].disabled, true);
    assert.match(container.textContent, /任务已停止，无法继续发送消息/);
    const sendBtns1 = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.className.includes("send-btn"),
    );
    assert.equal(sendBtns1.length, 1);
    assert.equal(sendBtns1[0].disabled, true);
    assert.equal(
      invokeCalls.filter((c) => c.cmd === "send_task_message").length,
      0,
    );

    // 2. Switch to active waiting_user task and send -> optimistic message uses "Demo User" (not "我").
    const switchBtn = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.getAttribute("data-switch") === "active",
    )[0];
    await act(async () => {
      switchBtn.dispatchEvent({ type: "click", bubbles: true });
      await flushTicks(6);
    });

    const textareas2 = findElements(container, (el) => el.tagName === "TEXTAREA");
    assert.equal(textareas2[0].disabled, false);
    await act(async () => {
      // Simulate React controlled textarea input via Enter key after setting value
      const desc = Object.getOwnPropertyDescriptor(
        Object.getPrototypeOf(textareas2[0]),
        "value",
      );
      textareas2[0].value = "你好";
      textareas2[0].dispatchEvent({ type: "input", bubbles: true });
      await flushTicks(2);
    });
    // Trigger send via click after setting value directly on React fiber onChange if needed
    const reactPropsKey = Object.keys(textareas2[0]).find((k) => k.startsWith("__reactProps$"));
    if (reactPropsKey && textareas2[0][reactPropsKey]?.onChange) {
      await act(async () => {
        textareas2[0][reactPropsKey].onChange({
          target: { value: "你好", selectionStart: 2 },
          nativeEvent: { isComposing: false },
        });
        await flushTicks(2);
      });
    }
    const sendBtns2 = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.className.includes("send-btn"),
    );
    assert.equal(sendBtns2[0].disabled, false);

    await act(async () => {
      sendBtns2[0].dispatchEvent({ type: "click", bubbles: true });
      await flushTicks(2);
    });

    assert.match(container.textContent, /Demo User/);
    assert.match(container.textContent, /研究员正在准备…/);
    assert.ok(!container.textContent.includes(">我<"));

    resolveSend({
      status: "sent",
      mode_config_notice: null,
      warning_message: null,
      blocking_reasons: [],
      session: activeSession,
      registered_run_id: "run-1",
    });
    await act(async () => {
      await flushTicks(4);
    });

    await act(async () => {
      root.unmount();
    });
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.HTMLElement = prevHTMLElement;
    globalThis.IS_REACT_ACT_ENVIRONMENT = prevAct;
    globalThis.__TAURI_INVOKE_MOCK__ = prevInvoke;
  }
});

test("TaskWorkspace uses unified '结果待确认' wording for outcome_unknown", async () => {
  const { document, window } = createMiniDom();
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevHTMLElement = globalThis.HTMLElement;
  const prevAct = globalThis.IS_REACT_ACT_ENVIRONMENT;
  const prevInvoke = globalThis.__TAURI_INVOKE_MOCK__;

  globalThis.window = window;
  globalThis.document = document;
  globalThis.HTMLElement = window.HTMLElement;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  try {
    const React = await import("react");
    const { act } = React;
    const { createRoot } = await import("react-dom/client");
    const { tw } = await loadModules();
    const { TaskWorkspace } = tw;

    const unknownSession = makeSession("outcome_unknown");
    unknownSession.write_lock_held = true;

    globalThis.__TAURI_INVOKE_MOCK__ = async (cmd) => {
      if (cmd === "list_task_sessions") return [unknownSession];
      if (cmd === "list_browser_sessions") return [];
      throw new Error(`unexpected invoke: ${cmd}`);
    };

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    await act(async () => {
      root.render(
        React.createElement(TaskWorkspace, {
          activeProject: null,
          localProject: {
            project_id: "proj-1",
            name: "测试项目",
            workspace_dir: "/tmp/ws",
          },
          userDisplayName: "Demo User",
          busy: false,
          setBusy: () => {},
          setErrorMsg: () => {},
          shellSidebarManaged: true,
          externalSessions: [unknownSession],
          setExternalSessions: () => {},
          externalSelectedTaskId: unknownSession.task_id,
          setExternalSelectedTaskId: () => {},
        }),
      );
      await flushTicks(6);
    });

    assert.match(container.textContent, /结果待确认/);
    assert.match(container.textContent, /部署或停止结果待确认/);
    assert.match(container.textContent, /任务结果待确认，请先完成结果核查/);
    assert.ok(!container.textContent.includes("结果未知"));

    await act(async () => {
      root.unmount();
    });
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.HTMLElement = prevHTMLElement;
    globalThis.IS_REACT_ACT_ENVIRONMENT = prevAct;
    globalThis.__TAURI_INVOKE_MOCK__ = prevInvoke;
  }
});
