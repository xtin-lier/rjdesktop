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
        const items = [...child.childNodes];
        for (const item of items) this.insertBefore(item, ref);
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
    blur() {}
  }

  class FakeText extends FakeNode {
    constructor(text) {
      super(3, "#text");
      this.data = text;
    }
    get nodeValue() {
      return this.data;
    }
    set nodeValue(v) {
      this.data = String(v);
    }
    get textContent() {
      return this.data;
    }
  }

  class FakeComment extends FakeNode {
    constructor(text) {
      super(8, "#comment");
      this.data = text;
    }
  }

  class FakeDocument extends FakeNode {
    constructor() {
      super(9, "#document");
      this.ownerDocument = this;
      this.documentElement = new FakeElement("html");
      this.documentElement.ownerDocument = this;
      this.head = new FakeElement("head");
      this.body = new FakeElement("body");
      this.documentElement.appendChild(this.head);
      this.documentElement.appendChild(this.body);
      this.defaultView = null;
      this.activeElement = null;
      this.oninput = null;
      this.onchange = null;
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
async function loadOnboardingModule() {
  if (!cachedBundleDir) {
    cachedBundleDir = fs.mkdtempSync(path.join(DESKTOP_ROOT, "tests", ".tmp-bundle-"));
    const outfile = path.join(cachedBundleDir, "bundle.mjs");
    await build({
      entryPoints: [path.join(DESKTOP_ROOT, "src/components/OnboardingGate.tsx")],
      bundle: true,
      format: "esm",
      platform: "neutral",
      mainFields: ["module", "main"],
      jsx: "automatic",
      outfile,
      define: {
        "import.meta.env": JSON.stringify({ DEV: false, PROD: true }),
      },
      external: ["react", "react-dom", "react-dom/client", "react/jsx-runtime", "@tauri-apps/api/*"],
    });
  }
  const outfile = path.join(cachedBundleDir, "bundle.mjs");
  return import(pathToFileURL(outfile).href);
}

test.after(() => {
  if (cachedBundleDir && fs.existsSync(cachedBundleDir)) {
    fs.rmSync(cachedBundleDir, { recursive: true, force: true });
  }
});

test("OnboardingGate helper functions produce per-account dir and Chinese mismatch message", async () => {
  const mod = await loadOnboardingModule();
  assert.equal(
    mod.buildRecommendedWorkspaceDir("/Users/alice/", "acc-demo-1"),
    "/Users/alice/RJWork/acc-demo-1",
  );
  assert.equal(
    mod.buildRecommendedWorkspaceDir("/Users/alice/", "acc-readonly-3"),
    "/Users/alice/RJWork/acc-readonly-3",
  );
  const translated = mod.formatWorkspaceError(
    "workspace owner mismatch: expected account acc-readonly-3, found acc-demo-1",
    "acc-readonly-3",
  );
  assert.match(translated ?? "", /已被其他账号（acc-demo-1）绑定/);
  assert.match(translated ?? "", /acc-readonly-3/);
});

test("OnboardingGate keeps custom choice and continuous typing across async callbacks", async () => {
  const { document, window } = createMiniDom();
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevHTMLElement = globalThis.HTMLElement;
  const prevAct = globalThis.IS_REACT_ACT_ENVIRONMENT;

  globalThis.window = window;
  globalThis.document = document;
  globalThis.HTMLElement = window.HTMLElement;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  try {
    const React = await import("react");
    const { act } = React;
    const { createRoot } = await import("react-dom/client");
    const mod = await loadOnboardingModule();
    const { OnboardingGate } = mod;

    let resolveHome;
    const homePromise = new Promise((r) => {
      resolveHome = r;
    });

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    function Harness() {
      const [workspaceInput, setWorkspaceInput] = React.useState("");
      const [createIfMissing, setCreateIfMissing] = React.useState(true);
      return React.createElement(OnboardingGate, {
        status: {
          version: "0.1.0",
          authenticated: true,
          identity: {
            account_id: "acc-demo-1",
            display_name: "Demo User",
            roles: ["reviewer"],
          },
          bound_workspace: null,
          authorized_projects: [],
          active_project: null,
          deployment_config_error: null,
        },
        isReleaseBuild: true,
        bound: null,
        projects: [],
        selectedProjectId: "",
        onSelectProjectId: () => {},
        cloudUrlInput: "https://cloud.example.test:18443",
        onCloudUrlChange: () => {},
        caCertInput: "",
        onCaCertChange: () => {},
        workspaceInput,
        onWorkspaceInputChange: setWorkspaceInput,
        createIfMissing,
        onCreateIfMissingChange: setCreateIfMissing,
        loginPendingUrl: null,
        diagnostics: null,
        selfCheck: null,
        busy: false,
        selfCheckBusy: false,
        errorMsg: null,
        onStartLogin: () => {},
        onCancelLoginWait: () => {},
        onDiagnostics: () => {},
        onRunSelfCheck: () => {},
        onBindWorkspace: () => {},
        onOpenProject: () => {},
        onLogout: () => {},
        resolveHomeDir: () => homePromise,
      });
    }

    await act(async () => {
      root.render(React.createElement(Harness));
      await flushTicks();
    });

    const customBtn = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.includes("指定其他本地目录"),
    )[0];
    assert.ok(customBtn, "custom directory radio button should exist");
    await act(async () => {
      customBtn.dispatchEvent({
        type: "click",
        bubbles: true,
        cancelable: true,
        preventDefault() {},
        stopPropagation() {},
      });
      await flushTicks();
    });

    const typedSteps = ["/U", "/Us", "/Users", "/Users/custom-work", "/Users/custom-work/prj"];
    for (const nextVal of typedSteps) {
      const inputEl = findElements(
        container,
        (el) => el.tagName === "INPUT" && el.type === "text",
      )[0];
      assert.ok(inputEl, "custom directory text input must stay visible while typing");
      await act(async () => {
        const setter = Object.getOwnPropertyDescriptor(
          Object.getPrototypeOf(inputEl),
          "value",
        )?.set;
        setter?.call(inputEl, nextVal);
        inputEl.dispatchEvent({
          type: "input",
          bubbles: true,
          cancelable: true,
          preventDefault() {},
          stopPropagation() {},
        });
        inputEl.dispatchEvent({
          type: "change",
          bubbles: true,
          cancelable: true,
          preventDefault() {},
          stopPropagation() {},
        });
        await flushTicks();
      });
    }

    // Async resolveHomeDir completes AFTER user chose custom and typed.
    await act(async () => {
      resolveHome("/Users/alice");
      await flushTicks(10);
    });

    const customBtnAfter = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.includes("指定其他本地目录"),
    )[0];
    assert.match(customBtnAfter.className, /\bon\b/, "custom choice must stay selected");

    const recBtnAfter = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.includes("推荐默认目录"),
    )[0];
    assert.ok(recBtnAfter, "recommended option renders once homeDir resolves");
    assert.doesNotMatch(recBtnAfter.className, /\bon\b/, "recommended option must not steal focus");

    const inputAfter = findElements(
      container,
      (el) => el.tagName === "INPUT" && el.type === "text",
    )[0];
    assert.ok(inputAfter, "custom text input must still be rendered");
    assert.equal(inputAfter.value, "/Users/custom-work/prj");

    await act(async () => {
      root.unmount();
    });
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.HTMLElement = prevHTMLElement;
    globalThis.IS_REACT_ACT_ENVIRONMENT = prevAct;
  }
});
