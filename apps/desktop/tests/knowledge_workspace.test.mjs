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
    get textContent() {
      if (this.nodeType === 3) return this.nodeValue ?? "";
      return this.childNodes.map((c) => c.textContent).join("");
    }
    set textContent(v) {
      this.childNodes = [];
      if (v !== "" && v != null) {
        const txt = this.ownerDocument.createTextNode(String(v));
        this.appendChild(txt);
      }
    }
  }

  class FakeText extends FakeNode {
    constructor(value) {
      super(3, "#text");
      this.nodeValue = String(value);
    }
  }

  class FakeComment extends FakeNode {
    constructor(value) {
      super(8, "#comment");
      this.nodeValue = String(value);
    }
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1, tagName.toUpperCase());
      this.tagName = tagName.toUpperCase();
      this.attributes = new Map();
      this.style = {};
      this.className = "";
      this.disabled = false;
      this.type = "";
      this.value = "";
      this.checked = false;
    }
    setAttribute(name, val) {
      const s = String(val);
      this.attributes.set(name, s);
      if (name === "class") this.className = s;
      else if (name === "type") this.type = s;
      else if (name === "value") this.value = s;
      else if (name === "disabled") this.disabled = true;
    }
    getAttribute(name) {
      return this.attributes.get(name) ?? null;
    }
    removeAttribute(name) {
      this.attributes.delete(name);
      if (name === "disabled") this.disabled = false;
    }
    addEventListener(type, fn) {
      let map = listeners.get(this);
      if (!map) {
        map = new Map();
        listeners.set(this, map);
      }
      let set = map.get(type);
      if (!set) {
        set = new Set();
        map.set(type, set);
      }
      set.add(fn);
    }
    removeEventListener(type, fn) {
      listeners.get(this)?.get(type)?.delete(fn);
    }
    dispatchEvent(evt) {
      const event = {
        ...evt,
        target: evt.target ?? this,
        currentTarget: this,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopPropagation() {},
      };
      let node = this;
      while (node) {
        event.currentTarget = node;
        const set = listeners.get(node)?.get(event.type);
        if (set) {
          for (const fn of [...set]) fn.call(node, event);
        }
        if (!event.bubbles) break;
        node = node.parentNode;
      }
      return !event.defaultPrevented;
    }
    focus() {}
    click() {
      this.dispatchEvent({ type: "click", bubbles: true, cancelable: true });
    }
  }

  class FakeDocument extends FakeNode {
    constructor() {
      super(9, "#document");
      this.ownerDocument = this;
      this.documentElement = this.createElement("html");
      this.body = this.createElement("body");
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
    createTextNode(val) {
      const t = new FakeText(val);
      t.ownerDocument = this;
      return t;
    }
    createComment(val) {
      const c = new FakeComment(val);
      c.ownerDocument = this;
      return c;
    }
    createDocumentFragment() {
      const f = new FakeNode(11, "#document-fragment");
      f.ownerDocument = this;
      return f;
    }
    addEventListener(type, fn) {
      FakeElement.prototype.addEventListener.call(this, type, fn);
    }
    removeEventListener(type, fn) {
      FakeElement.prototype.removeEventListener.call(this, type, fn);
    }
  }

  const document = new FakeDocument();
  document.activeElement = document.body;
  class FakeHTMLIFrameElement extends FakeElement {}
  const window = {
    document,
    HTMLElement: FakeElement,
    HTMLIFrameElement: FakeHTMLIFrameElement,
    Node: FakeNode,
    Element: FakeElement,
    addEventListener() {},
    removeEventListener() {},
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

async function flushTicks(n = 8) {
  for (let i = 0; i < n; i += 1) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

let cachedBundleDir = null;
async function loadKnowledgeModule() {
  if (!cachedBundleDir) {
    cachedBundleDir = fs.mkdtempSync(path.join(DESKTOP_ROOT, "tests", ".tmp-kn-bundle-"));
    const outfile = path.join(cachedBundleDir, "bundle.mjs");
    await build({
      entryPoints: [path.join(DESKTOP_ROOT, "src/components/KnowledgeWorkspace.tsx")],
      bundle: true,
      format: "esm",
      platform: "neutral",
      mainFields: ["module", "main"],
      jsx: "automatic",
      outfile,
      define: {
        "import.meta.env": JSON.stringify({ DEV: false, PROD: true }),
      },
      external: ["react", "react-dom", "react-dom/client", "react/jsx-runtime"],
      plugins: [
        {
          name: "mock-tauri-core",
          setup(b) {
            b.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({
              path: "mock-tauri-core",
              namespace: "mock-tauri",
            }));
            b.onLoad({ filter: /.*/, namespace: "mock-tauri" }, () => ({
              contents: `export function invoke(cmd, args) { return globalThis.__MOCK_TAURI_INVOKE__(cmd, args); }`,
              loader: "js",
            }));
          },
        },
      ],
    });
  }
  return import(pathToFileURL(path.join(cachedBundleDir, "bundle.mjs")).href);
}

test.after(() => {
  if (cachedBundleDir && fs.existsSync(cachedBundleDir)) {
    fs.rmSync(cachedBundleDir, { recursive: true, force: true });
  }
});

test("P2-173 error formatters use distinct Chinese copy for list vs upload and hide raw engine details", async () => {
  const mod = await loadKnowledgeModule();
  const listErr = mod.formatDocumentListError("network timeout from weknora");
  const uploadErr = mod.formatDocumentUploadError("network timeout from weknora");
  const delErr = mod.formatDocumentDeleteError("403 document_delete_forbidden");
  const parseFail = mod.formatDocumentParseFailure();

  assert.notEqual(listErr, uploadErr, "list and upload errors must have distinct copy");
  assert.match(listErr, /文档列表/);
  assert.doesNotMatch(listErr, /上传/);
  assert.match(uploadErr, /上传/);
  assert.match(delErr, /无权删除/);
  assert.match(parseFail, /解析未完成/);
  for (const text of [listErr, uploadErr, delErr, parseFail]) {
    assert.doesNotMatch(text.toLowerCase(), /weknora/);
  }
});

test("KnowledgeWorkspace renders list error with retry (never empty state), hides raw parse error_message, gates delete with confirm, and shows realtime badge + warning", async () => {
  const { document, window } = createMiniDom();
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevHTMLElement = globalThis.HTMLElement;
  const prevAct = globalThis.IS_REACT_ACT_ENVIRONMENT;
  const prevInvoke = globalThis.__MOCK_TAURI_INVOKE__;

  globalThis.window = window;
  globalThis.document = document;
  globalThis.HTMLElement = window.HTMLElement;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;

  let listShouldFail = true;
  const deletedDocIds = [];

  globalThis.__MOCK_TAURI_INVOKE__ = async (cmd, args) => {
    if (cmd === "get_knowledge_overview") {
      return {
        project_id: "proj-demo-1",
        can_read_knowledge: true,
        can_read_snippets: false,
        snapshot: {
          project_id: "proj-demo-1",
          knowledge_snapshot_id: "ks-demo-1",
          index_status: "ready",
          stale_reason: null,
          commit: "abcdef123456",
          parser_version: "rj-parser-2.1.0",
          indexed_at: "2026-12-11T00:00:00Z",
          coverage_note: null,
        },
        hits: [],
        quota: {
          single_max_lines: 80,
          single_max_bytes: 8192,
          run_max_lines: 400,
          run_max_bytes: 40960,
          daily_max_lines: 2000,
          daily_max_bytes: 204800,
          rolling_30d_max_percent: 20,
          run_used_lines: 0,
          run_used_bytes: 0,
          daily_used_lines: 0,
          daily_used_bytes: 0,
          remaining_quota: 2000,
          suspended_reason: null,
          file_ledgers: [],
        },
        cached_links: [],
      };
    }
    if (cmd === "search_project_knowledge") {
      return {
        snapshot: {
          project_id: "proj-demo-1",
          knowledge_snapshot_id: "ks-demo-1",
          index_status: "ready",
          stale_reason: null,
          commit: "abcdef123456",
          parser_version: "rj-parser-2.1.0",
          indexed_at: "2026-12-11T00:00:00Z",
          coverage_note: null,
        },
        hits: [
          {
            evidence_id: "wk-chunk-1",
            project_id: "proj-demo-1",
            knowledge_snapshot_id: null,
            evidence_type: "document",
            title: "对账容差制度",
            source: "项目文档库（实时）",
            governance_summary: "月结锁定期固定为每月25日至次月3日。",
            repo: null,
            commit: null,
            file_path: "policy.md",
            canonical_file_path: "policy.md",
            content_fingerprint: null,
            line_start: null,
            line_end: null,
            total_lines: null,
            parser_version: "weknora-0.9.1",
            indexed_at: "2026-12-11T00:00:00Z",
            requires_snippet_capability: false,
            is_realtime: true,
          },
        ],
        next_cursor: null,
        has_more: false,
        total_hits: 1,
        total_is_approx: false,
        type_counts: { document: 1 },
        overview_grouped: false,
        quota_summary: {
          single_max_lines: 80,
          single_max_bytes: 8192,
          run_max_lines: 400,
          run_max_bytes: 40960,
          daily_max_lines: 2000,
          daily_max_bytes: 204800,
          rolling_30d_max_percent: 20,
          run_used_lines: 0,
          run_used_bytes: 0,
          daily_used_lines: 0,
          daily_used_bytes: 0,
          remaining_quota: 2000,
          suspended_reason: null,
          file_ledgers: [],
        },
        document_search_warning: "项目文档实时检索暂时不可用，当前仅展示已索引的代码与表结构结果，请稍后重试。",
      };
    }
    if (cmd === "list_knowledge_documents") {
      if (listShouldFail) {
        throw new Error("502 upstream timeout");
      }
      return {
        project_id: "proj-demo-1",
        documents: [
          {
            doc_id: "wkdoc-can-del",
            project_id: "proj-demo-1",
            filename: "own.md",
            title: "我的制度文档",
            content_type: "text/markdown",
            byte_size: 1024,
            sha256: "a",
            parse_status: "completed",
            error_message: null,
            uploaded_by_account_id: "acc-1",
            can_delete: true,
            created_at: "2026-12-11T00:00:00Z",
          },
          {
            doc_id: "wkdoc-failed-other",
            project_id: "proj-demo-1",
            filename: "broken.pdf",
            title: "解析失败文档",
            content_type: "application/pdf",
            byte_size: 2048,
            sha256: "b",
            parse_status: "failed",
            error_message: "WeKnora internal panic: summary model returned empty output",
            uploaded_by_account_id: "acc-other",
            can_delete: false,
            created_at: "2026-12-11T00:00:00Z",
          },
        ].filter((d) => !deletedDocIds.includes(d.doc_id)),
      };
    }
    if (cmd === "delete_knowledge_document") {
      deletedDocIds.push(args.docId);
      return { deleted: true, doc_id: args.docId, project_id: "proj-demo-1" };
    }
    throw new Error(`unexpected command: ${cmd}`);
  };

  try {
    const React = await import("react");
    const { act } = React;
    const { createRoot } = await import("react-dom/client");
    const { KnowledgeWorkspace } = await loadKnowledgeModule();

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    await act(async () => {
      root.render(
        React.createElement(KnowledgeWorkspace, {
          activeProject: {
            project_id: "proj-demo-1",
            name: "测试项目",
            capabilities: ["knowledge.read"],
          },
          localProject: {
            project_id: "proj-demo-1",
            name: "测试项目",
            local_dir: "/tmp/proj",
          },
          busy: false,
          setBusy: () => {},
          setErrorMsg: () => {},
        }),
      );
      await flushTicks(12);
    });

    // 1. Search tab shows realtime badge and degraded warning (P2-167)
    assert.match(container.textContent, /实时/);
    assert.match(container.textContent, /项目文档实时检索暂时不可用/);

    // 2. Switch to "项目文档" tab while list_knowledge_documents is failing (P2-173)
    const docsTabBtn = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.includes("项目文档"),
    )[0];
    assert.ok(docsTabBtn, "项目文档 tab button should exist");
    await act(async () => {
      docsTabBtn.click();
      await flushTicks(10);
    });

    assert.match(container.textContent, /文档列表加载/);
    assert.doesNotMatch(container.textContent, /暂无已上传文档/);
    const retryBtn = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.trim() === "重试",
    )[0];
    assert.ok(retryBtn, "重试 button should appear on list failure");

    // 3. Click 重试 after server recovers -> shows documents, hides English error_message
    listShouldFail = false;
    await act(async () => {
      retryBtn.click();
      await flushTicks(10);
    });

    assert.match(container.textContent, /我的制度文档/);
    assert.match(container.textContent, /解析失败：文档解析未完成/);
    assert.doesNotMatch(container.textContent, /summary model returned empty output/);
    assert.doesNotMatch(container.textContent, /WeKnora internal panic/);

    // 4. Only can_delete=true doc shows 删除 button; clicking requires secondary confirm (P2-166)
    const delButtons = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.trim() === "删除",
    );
    assert.equal(delButtons.length, 1, "only can_delete=true document should show 删除 button");

    await act(async () => {
      delButtons[0].click();
      await flushTicks(6);
    });
    assert.match(container.textContent, /确认删除文档「我的制度文档」/);
    assert.equal(deletedDocIds.length, 0, "must not delete before secondary confirmation");

    const confirmBtn = findElements(
      container,
      (el) => el.tagName === "BUTTON" && el.textContent.trim() === "确认删除",
    )[0];
    assert.ok(confirmBtn, "确认删除 button should appear");
    await act(async () => {
      confirmBtn.click();
      await flushTicks(10);
    });

    assert.deepEqual(deletedDocIds, ["wkdoc-can-del"]);
    assert.match(container.textContent, /已删除文档「我的制度文档」/);

    await act(async () => {
      root.unmount();
    });
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.HTMLElement = prevHTMLElement;
    globalThis.IS_REACT_ACT_ENVIRONMENT = prevAct;
    globalThis.__MOCK_TAURI_INVOKE__ = prevInvoke;
  }
});
