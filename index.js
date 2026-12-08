export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // CORSプリフライト
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: applyHeaders({
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type"
        })
      });
    }

    // 1. サイト診断API (/api/scan)
    if (url.pathname === "/api/scan") {
      const target = url.searchParams.get("url");
      if (!target) return jsonResponse({ ok: false, error: "URLを入力してください" }, 400);

      try {
        const normalizedUrl = target.startsWith("http") ? target : `https://${target}`;
        const startTime = Date.now();
        const res = await fetch(normalizedUrl, {
          headers: {
            "User-Agent": "Mozilla/5.0 (compatible; TororinchoAuditBot/2.0; +https://tororincho.ru540044.workers.dev)"
          },
          redirect: "follow"
        });
        const responseTime = Date.now() - startTime;
        const html = await res.text();

        const headersObj = {};
        res.headers.forEach((value, key) => {
          headersObj[key.toLowerCase()] = value;
        });

        const origin = new URL(res.url).origin;
        let hasLlmsTxt = false;
        let hasRobotsTxt = false;
        try {
          const llmsRes = await fetch(`${origin}/llms.txt`);
          hasLlmsTxt = llmsRes.status === 200;
        } catch (e) {}
        try {
          const robotsRes = await fetch(`${origin}/robots.txt`);
          hasRobotsTxt = robotsRes.status === 200;
        } catch (e) {}

        return jsonResponse({
          ok: true,
          finalUrl: res.url,
          status: res.status,
          responseTime,
          headers: headersObj,
          html: html.slice(0, 150000),
          hasLlmsTxt,
          hasRobotsTxt
        });
      } catch (err) {
        return jsonResponse({ ok: false, error: `接続エラー: ${err.message}` }, 500);
      }
    }

    // 2. 外部CSS配信（CSP 'unsafe-inline' 回避＆デザイン維持用）
    if (url.pathname === "/style.css") {
      return new Response(CSS_CONTENT, {
        headers: applyHeaders({ "Content-Type": "text/css; charset=utf-8" })
      });
    }

    // 3. 外部JS配信（CSP 'unsafe-inline' 回避＆全機能ロジック）
    if (url.pathname === "/app.js") {
      return new Response(JS_CONTENT, {
        headers: applyHeaders({ "Content-Type": "application/javascript; charset=utf-8" })
      });
    }

    // 4. メインHTML配信
    return new Response(HTML_CONTENT, {
      headers: applyHeaders({ "Content-Type": "text/html; charset=utf-8" })
    });
  }
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: applyHeaders({ "Content-Type": "application/json; charset=utf-8" })
  });
}

function applyHeaders(baseHeaders) {
  const headers = new Headers(baseHeaders);
  headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  headers.set(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; connect-src 'self' https:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests;"
  );
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  return headers;
}

const CSS_CONTENT = `
:root {
  --bg: #0b0f19;
  --card: #111827;
  --border: #1f2937;
  --text: #f3f4f6;
  --muted: #9ca3af;
  --accent: #3b82f6;
  --accent-hover: #2563eb;
  --success: #10b981;
  --warn: #f59e0b;
  --danger: #ef4444;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
  padding: 20px;
}
.container { max-width: 960px; margin: 0 auto; }
header {
  display: flex; justify-content: space-between; align-items: center;
  padding: 16px 0 28px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
}
.logo { font-size: 1.5rem; font-weight: 800; letter-spacing: 0.04em; color: #fff; }
.logo span { color: var(--accent); }
.badge-top {
  background: rgba(16, 185, 129, 0.15); color: var(--success);
  border: 1px solid rgba(16, 185, 129, 0.4);
  padding: 4px 12px; border-radius: 999px; font-size: 0.8rem; font-weight: 700;
}
.card {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 14px; padding: 24px; margin-bottom: 20px;
}
.search-box { display: flex; gap: 10px; flex-wrap: wrap; }
input[type="text"], textarea {
  width: 100%; background: #070a12; border: 1px solid var(--border);
  color: var(--text); padding: 12px 16px; border-radius: 10px; font-size: 1rem;
}
.search-box input { flex: 1; min-width: 240px; }
button {
  background: var(--accent); color: #fff; border: none;
  padding: 12px 22px; border-radius: 10px; font-weight: 700;
  cursor: pointer; transition: 0.2s; font-size: 0.95rem;
}
button:hover { background: var(--accent-hover); }
button.secondary { background: #1f2937; border: 1px solid #374151; }
button.secondary:hover { background: #374151; }
.tabs { display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }
.tab-btn {
  background: var(--card); border: 1px solid var(--border);
  color: var(--muted); padding: 10px 16px; border-radius: 10px;
}
.tab-btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.score-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 14px; margin-bottom: 20px;
}
.score-box {
  background: #070a12; border: 1px solid var(--border);
  border-radius: 12px; padding: 18px; text-align: center;
}
.score-val { font-size: 2rem; font-weight: 800; color: var(--success); margin: 4px 0; }
.score-label { font-size: 0.85rem; color: var(--muted); }
.check-item {
  border-left: 4px solid var(--success); background: #070a12;
  padding: 14px 16px; border-radius: 8px; margin-bottom: 10px;
}
.check-item.fail { border-left-color: var(--warn); }
.check-header { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
.cat-tag {
  font-size: 0.72rem; background: #1f2937; padding: 2px 8px;
  border-radius: 6px; color: var(--accent); font-weight: 700;
}
.check-detail { font-size: 0.88rem; color: var(--muted); }
textarea.code-out {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.85rem; height: 150px; margin: 10px 0;
}
.hidden { display: none; }
@media print {
  body { background: #fff; color: #000; }
  .search-box, .tabs, button { display: none !important; }
  .card, .score-box, .check-item { background: #fff; border: 1px solid #ccc; color: #000; }
}
`;

const JS_CONTENT = `
document.addEventListener("DOMContentLoaded", () => {
  const urlInput = document.getElementById("targetUrl");
  const scanBtn = document.getElementById("scanBtn");
  const loadingBox = document.getElementById("loadingBox");
  const resultSection = document.getElementById("resultSection");

  // タブ切り替え
  document.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll("[data-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll("[data-panel]").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const panel = document.querySelector(\`[data-panel="\${target}"]\`);
      if (panel) panel.classList.add("active");
    });
  });

  // 診断開始
  scanBtn.addEventListener("click", () => {
    const val = urlInput.value.trim();
    if (!val) return alert("診断するURLを入力してください");
    runAudit(val);
  });

  // サンプルURLボタン
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const preset = btn.getAttribute("data-preset");
      urlInput.value = preset;
      runAudit(preset);
    });
  });

  // コピーボタン
  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const el = document.getElementById(btn.getAttribute("data-copy"));
      if (!el) return;
      await navigator.clipboard.writeText(el.value);
      const orig = btn.innerText;
      btn.innerText = "コピー完了！";
      setTimeout(() => (btn.innerText = orig), 1500);
    });
  });

  // PDFレポート印刷
  document.getElementById("printBtn").addEventListener("click", () => window.print());

  // パスワード暗号化生成
  document.getElementById("genPassBtn").addEventListener("click", () => {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=";
    const arr = new Uint32Array(28);
    crypto.getRandomValues(arr);
    let out = "";
    for (let i = 0; i < arr.length; i++) out += chars[arr[i] % chars.length];
    document.getElementById("passOut").value = out;
  });

  async function runAudit(targetUrl) {
    loadingBox.classList.remove("hidden");
    resultSection.classList.add("hidden");
    try {
      const res = await fetch(\`/api/scan?url=\${encodeURIComponent(targetUrl)}\`);
      const data = await res.json();
      if (!data.ok) throw new Error(data.error || "診断に失敗しました");

      const h = data.headers || {};
      const html = data.html || "";
      const checks = [];
      let sec = 0;

      const hasHsts = !!h["strict-transport-security"];
      if (hasHsts) sec += 25;
      checks.push({ cat: "Security", name: "HSTS (強制HTTPS暗号化)", pass: hasHsts, detail: hasHsts ? h["strict-transport-security"] : "未設定（HTTPダウングレードの危険）" });

      const csp = h["content-security-policy"] || "";
      const hasCsp = !!csp;
      const unsafe = csp.includes("unsafe-inline") || csp.includes("unsafe-eval");
      if (hasCsp && !unsafe) sec += 30;
      else if (hasCsp) sec += 10;
      checks.push({ cat: "Security", name: "Content-Security-Policy (CSP)", pass: hasCsp && !unsafe, detail: !hasCsp ? "未設定（XSS攻撃リスク）" : unsafe ? "unsafe-inlineが含まれています" : "世界基準の厳格CSP有効" });

      const hasXfo = !!h["x-frame-options"] || csp.includes("frame-ancestors");
      if (hasXfo) sec += 15;
      checks.push({ cat: "Security", name: "クリックジャッキング防御", pass: hasXfo, detail: hasXfo ? "保護済み" : "未設定" });

      const hasXcto = h["x-content-type-options"] === "nosniff";
      if (hasXcto) sec += 15;
      checks.push({ cat: "Security", name: "MIMEスニッフィング防止 (nosniff)", pass: hasXcto, detail: hasXcto ? "有効" : "未設定" });

      const hasRef = !!h["referrer-policy"];
      const hasPerm = !!h["permissions-policy"];
      if (hasRef) sec += 10;
      if (hasPerm) sec += 5;
      checks.push({ cat: "Security", name: "Referrer / Permissions Policy", pass: hasRef && hasPerm, detail: \`Referrer: \${hasRef ? "済" : "未"} / Permissions: \${hasPerm ? "済" : "未"}\` });

      const titleMatch = html.match(/<title[^>]*>([\\s\\S]*?)<\\/title>/i);
      const title = titleMatch ? titleMatch[1].trim() : "未設定";
      const descMatch = html.match(/<meta[^>]*name=["']description["'][^>]*content=["']([\\s\\S]*?)["']/i);
      const desc = descMatch ? descMatch[1].trim() : "未設定";
      const hasJsonLd = html.includes("application/ld+json");

      let seo = 0;
      if (title !== "未設定") seo += 25;
      if (desc !== "未設定") seo += 25;
      if (/<meta[^>]*name=["']viewport["']/i.test(html)) seo += 15;
      if (hasJsonLd) seo += 20;
      if (data.hasLlmsTxt) seo += 15;

      checks.push({ cat: "AI / SEO", name: "構造化データ (JSON-LD)", pass: hasJsonLd, detail: hasJsonLd ? "検出済み" : "未実装（Google・AI検索で不利）" });
      checks.push({ cat: "AI / SEO", name: "AIクローラー対策 (/llms.txt)", pass: data.hasLlmsTxt, detail: data.hasLlmsTxt ? "設置済み" : "未設置（ChatGPT / Gemini 最適化の余地あり）" });

      const total = Math.round((sec + seo) / 2);
      const rank = total >= 95 ? "A+" : total >= 85 ? "A" : total >= 70 ? "B" : total >= 50 ? "C" : "D";

      document.getElementById("rankVal").innerText = rank;
      document.getElementById("totalVal").innerText = \`\${total} / 100\`;
      document.getElementById("secVal").innerText = \`\${sec} / 100\`;
      document.getElementById("seoVal").innerText = \`\${seo} / 100\`;
      document.getElementById("targetInfo").innerText = \`診断対象: \${data.finalUrl}（応答速度: \${data.responseTime}ms）\`;

      const list = document.getElementById("checkList");
      list.innerHTML = "";
      checks.forEach((c) => {
        const div = document.createElement("div");
        div.className = \`check-item \${c.pass ? "" : "fail"}\`;
        div.innerHTML = \`<div class="check-header"><span class="cat-tag">\${c.cat}</span><strong>\${c.pass ? "✅" : "⚠️"} \${esc(c.name)}</strong></div><div class="check-detail">\${esc(c.detail)}</div>\`;
        list.appendChild(div);
      });

      document.getElementById("codeHeaders").value = \`/*\\n  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\\n  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; connect-src 'self' https:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests;\\n  X-Frame-Options: DENY\\n  X-Content-Type-Options: nosniff\\n  Referrer-Policy: no-referrer\\n  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()\\n  Cross-Origin-Opener-Policy: same-origin\\n  Cross-Origin-Resource-Policy: same-origin\`;
      document.getElementById("codeJsonLd").value = JSON.stringify({ "@context": "https://schema.org", "@type": "Organization", name: title, url: data.finalUrl, description: desc }, null, 2);
      document.getElementById("codeLlms").value = \`# \${title}\\n> \${desc}\\n\\n## URL\\n- \${data.finalUrl}\`;

      loadingBox.classList.add("hidden");
      resultSection.classList.remove("hidden");
    } catch (err) {
      loadingBox.classList.add("hidden");
      alert(err.message);
    }
  }

  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
});
`;

const HTML_CONTENT = `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>TORORINCHO | Webセキュリティ & AI検索(LLMO) 監査プラットフォーム</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <div class="container">
    <header>
      <div class="logo">TORORINCHO <span>AUDIT</span></div>
      <div class="badge-top">MDN 155/100 A+ 基準エンジン</div>
    </header>

    <div class="card">
      <div class="search-box">
        <input type="text" id="targetUrl" placeholder="診断したいサイトURLを入力（例: https://example.com）">
        <button id="scanBtn">詳細監査を実行</button>
      </div>
      <div style="margin-top:12px; display:flex; gap:8px; flex-wrap:wrap;">
        <button class="secondary" data-preset="https://tororincho.ru540044.workers.dev/">自社サイト診断</button>
        <button class="secondary" data-preset="https://midoriba-system.ru540044.workers.dev/">Midoriba基準テスト</button>
      </div>
    </div>

    <div id="loadingBox" class="card hidden">解析中... HTTPヘッダー・SSL・AI検索構造をスキャンしています</div>

    <div id="resultSection" class="hidden">
      <div class="tabs">
        <button class="tab-btn active" data-tab="report">① 監査レポート</button>
        <button class="tab-btn" data-tab="patch">② 自動修正コード生成</button>
        <button class="tab-btn" data-tab="crypto">③ 軍事レベル暗号パスワード生成</button>
      </div>

      <div class="tab-panel active" data-panel="report">
        <div class="card">
          <p id="targetInfo" style="color:var(--muted); margin-bottom:14px; font-size:0.9rem;"></p>
          <div class="score-grid">
            <div class="score-box"><div class="score-label">総合ランク</div><div class="score-val" id="rankVal">-</div></div>
            <div class="score-box"><div class="score-label">総合スコア</div><div class="score-val" id="totalVal">-</div></div>
            <div class="score-box"><div class="score-label">セキュリティ</div><div class="score-val" id="secVal">-</div></div>
            <div class="score-box"><div class="score-label">AI検索 / SEO</div><div class="score-val" id="seoVal">-</div></div>
          </div>
          <div id="checkList"></div>
          <button id="printBtn" style="margin-top:14px;">提案書PDFとして保存 / 印刷</button>
        </div>
      </div>

      <div class="tab-panel" data-panel="patch">
        <div class="card">
          <h3>1. 世界最高基準（A+）HTTPセキュリティヘッダー（_headers）</h3>
          <textarea id="codeHeaders" class="code-out" readonly></textarea>
          <button data-copy="codeHeaders">ヘッダーコードをコピー</button>

          <h3 style="margin-top:20px;">2. AI検索・Googleリッチリザルト対応（JSON-LD）</h3>
          <textarea id="codeJsonLd" class="code-out" readonly></textarea>
          <button data-copy="codeJsonLd">JSON-LDをコピー</button>

          <h3 style="margin-top:20px;">3. ChatGPT / Gemini 向けサイト案内（/llms.txt）</h3>
          <textarea id="codeLlms" class="code-out" readonly></textarea>
          <button data-copy="codeLlms">llms.txtをコピー</button>
        </div>
      </div>

      <div class="tab-panel" data-panel="crypto">
        <div class="card">
          <h3>Web Crypto API 暗号学的乱数パスワード生成（28桁）</h3>
          <p style="color:var(--muted); font-size:0.9rem; margin:8px 0;">サーバー管理画面・DB・APIキー用の解読不能パスワードを生成します。</p>
          <input type="text" id="passOut" readonly placeholder="下のボタンを押して生成">
          <div style="margin-top:12px; display:flex; gap:10px;">
            <button id="genPassBtn">強力パスワード生成</button>
            <button class="secondary" data-copy="passOut">コピー</button>
          </div>
        </div>
      </div>
    </div>
  </div>
  <script src="/app.js"></script>
</body>
</html>`;
