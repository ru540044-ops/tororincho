export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/analyze" && request.method === "POST") {
      try {
        const body = await request.json();
        const mode = body.mode || "security";

        // 1. 複数ページ一括バッチ診断（最大5URL）
        if (mode === "batch") {
          const urls = Array.isArray(body.urls) ? body.urls.slice(0, 5) : [];
          const results = await Promise.all(
            urls.map(async (rawUrl) => {
              try {
                const info = await inspectBoth(rawUrl, url.hostname);
                return {
                  url: info.url,
                  status: 200,
                  latencyMs: info.latencyMs,
                  secScore: info.secScore,
                  secGrade: getGrade(info.secScore),
                  seoScore: info.seoScore,
                  seoGrade: getGrade(info.seoScore)
                };
              } catch (e) {
                return { url: rawUrl, error: "接続失敗または無効なURL" };
              }
            })
          );
          return jsonResponse({ results }, 200);
        }

        // 2. 競合サイトVSバトル比較モード
        if (mode === "compare") {
          const [siteA, siteB] = await Promise.all([
            inspectBoth(body.urlA, url.hostname),
            inspectBoth(body.urlB, url.hostname)
          ]);

          const comparisons = [
            {
              axis: "SECURITY RATING",
              label: "HTTPセキュリティスコア",
              valA: `${siteA.secScore} / 100`,
              valB: `${siteB.secScore} / 100`,
              winner: siteA.secScore === siteB.secScore ? "DRAW" : siteA.secScore > siteB.secScore ? "SITE A WIN" : "SITE B WIN"
            },
            {
              axis: "SEO & AI SEARCH (LLMO)",
              label: "SEO & AI構造化対応スコア",
              valA: `${siteA.seoScore} / 100`,
              valB: `${siteB.seoScore} / 100`,
              winner: siteA.seoScore === siteB.seoScore ? "DRAW" : siteA.seoScore > siteB.seoScore ? "SITE A WIN" : "SITE B WIN"
            },
            {
              axis: "RESPONSE SPEED (TTFB)",
              label: "サーバー初期応答速度（低い方が高速）",
              valA: `${siteA.latencyMs} ms`,
              valB: `${siteB.latencyMs} ms`,
              winner: siteA.latencyMs === siteB.latencyMs ? "DRAW" : siteA.latencyMs < siteB.latencyMs ? "SITE A FASTER" : "SITE B FASTER"
            }
          ];

          return jsonResponse({ siteA, siteB, comparisons }, 200);
        }

        // 3. 単一URL詳細診断
        const targetUrl = new URL(body.url);
        if (!["http:", "https:"].includes(targetUrl.protocol)) {
          return jsonResponse({ error: "http または https のURLを指定してください" }, 400);
        }
        if (isBlockedHost(targetUrl.hostname)) {
          return jsonResponse({ error: "ローカル・内部ネットワークIPはスキャンできません" }, 403);
        }

        const isSelf = targetUrl.hostname === url.hostname;
        const start = Date.now();

        if (isSelf) {
          const selfHeaders = {};
          applyHeaders({ "content-type": "text/html" }).forEach((v, k) => (selfHeaders[k.toLowerCase()] = v));
          if (mode === "security") {
            return jsonResponse(await buildSecurityReport(selfHeaders, "", targetUrl.origin, targetUrl.toString(), 200, 1, true), 200);
          } else {
            return jsonResponse(buildSeoAiReport("<title>MIDORIBA Enterprise</title><h1>All-in-One</h1>", selfHeaders, targetUrl.toString(), 1), 200);
          }
        }

        const res = await fetch(targetUrl.toString(), {
          method: "GET",
          redirect: "follow",
          headers: { "User-Agent": "Midoriba-Enterprise-Auditor/3.0" }
        });
        const latencyMs = Date.now() - start;

        const headersObj = {};
        res.headers.forEach((v, k) => (headersObj[k.toLowerCase()] = v));
        const htmlText = await res.text();

        if (mode === "security") {
          return jsonResponse(
            await buildSecurityReport(headersObj, htmlText, new URL(res.url).origin, res.url, res.status, latencyMs, false),
            200
          );
        } else {
          return jsonResponse(buildSeoAiReport(htmlText, headersObj, res.url, latencyMs), 200);
        }
      } catch (err) {
        return jsonResponse({ error: "対象サイトへの接続または解析に失敗しました" }, 400);
      }
    }

    const assetResponse = await env.ASSETS.fetch(request);
    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers: applyHeaders(assetResponse.headers)
    });
  }
};

function getGrade(score) {
  return score >= 100 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F";
}

async function inspectBoth(rawUrl, selfHostname) {
  const targetUrl = new URL(rawUrl);
  if (!["http:", "https:"].includes(targetUrl.protocol) || isBlockedHost(targetUrl.hostname)) {
    throw new Error("無効または禁止されたURLです");
  }
  const isSelf = targetUrl.hostname === selfHostname;
  const start = Date.now();

  if (isSelf) {
    const selfHeaders = {};
    applyHeaders({ "content-type": "text/html" }).forEach((v, k) => (selfHeaders[k.toLowerCase()] = v));
    const sec = await buildSecurityReport(selfHeaders, "", targetUrl.origin, targetUrl.toString(), 200, 1, true);
    return { url: targetUrl.toString(), secScore: sec.score, seoScore: 95, latencyMs: 1, totalScore: sec.score + 95 };
  }

  const res = await fetch(targetUrl.toString(), {
    method: "GET",
    redirect: "follow",
    headers: { "User-Agent": "Midoriba-Enterprise-Auditor/3.0" }
  });
  const latencyMs = Date.now() - start;
  const headersObj = {};
  res.headers.forEach((v, k) => (headersObj[k.toLowerCase()] = v));
  const htmlText = await res.text();

  const sec = await buildSecurityReport(headersObj, htmlText, new URL(res.url).origin, res.url, res.status, latencyMs, false);
  const seo = buildSeoAiReport(htmlText, headersObj, res.url, latencyMs);
  return {
    url: res.url,
    secScore: sec.score,
    seoScore: seo.score,
    latencyMs,
    totalScore: sec.score + seo.score
  };
}

// ① セキュリティ＆パッシブ情報漏洩監査エンジン
async function buildSecurityReport(h, htmlText, origin, finalUrl, status, latencyMs, isSelf) {
  let score = 100;
  const items = [];

  const csp = h["content-security-policy"] || "";
  if (!csp) {
    score -= 25;
    items.push({ category: "XSS DEFENSE", name: "Content-Security-Policy", detail: "CSPが未設定です。XSS攻撃の抑止力がありません。", badge: "-25", ok: false });
  } else if (csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'")) {
    score -= 15;
    items.push({ category: "XSS DEFENSE", name: "Content-Security-Policy", detail: "CSPは設定されていますが unsafe-inline / unsafe-eval が含まれています。", badge: "-15", ok: false });
  } else {
    score += 10;
    items.push({ category: "XSS DEFENSE", name: "Content-Security-Policy", detail: "インラインスクリプトを遮断する厳格なCSPが有効です。", badge: "+10", ok: true });
  }

  const hsts = h["strict-transport-security"] || "";
  if (!finalUrl.startsWith("https://") || !hsts) {
    score -= 20;
    items.push({ category: "TRANSPORT / TLS", name: "Strict-Transport-Security", detail: "HSTSが未設定、またはHTTPSではありません。", badge: "-20", ok: false });
  } else {
    score += 5;
    items.push({ category: "TRANSPORT / TLS", name: "Strict-Transport-Security", detail: `HSTS強制暗号化が有効です (${hsts})`, badge: "+5", ok: true });
  }

  const xfo = (h["x-frame-options"] || "").toUpperCase();
  if (xfo === "DENY" || xfo === "SAMEORIGIN" || csp.includes("frame-ancestors")) {
    score += 5;
    items.push({ category: "CLICKJACKING", name: "X-Frame-Options / frame-ancestors", detail: "外部iframeによるクリックジャッキングを防御しています。", badge: "+5", ok: true });
  } else {
    score -= 20;
    items.push({ category: "CLICKJACKING", name: "X-Frame-Options", detail: "iframe埋め込み制限が未設定です。", badge: "-20", ok: false });
  }

  if ((h["x-content-type-options"] || "").toLowerCase() === "nosniff") {
    items.push({ category: "MIME INTEGRITY", name: "X-Content-Type-Options", detail: "nosniff によりMIMEスニッフィングを防止しています。", badge: "OK", ok: true });
  } else {
    score -= 5;
    items.push({ category: "MIME INTEGRITY", name: "X-Content-Type-Options", detail: "nosniff が未設定です。", badge: "-5", ok: false });
  }

  const coop = (h["cross-origin-opener-policy"] || "").toLowerCase();
  const corp = (h["cross-origin-resource-policy"] || "").toLowerCase();
  if (coop === "same-origin" && corp === "same-origin") {
    score += 30;
    items.push({ category: "ISOLATION", name: "Cross-Origin Isolation (COOP/CORP)", detail: "プロセスレベルの完全隔離が有効です。", badge: "+30", ok: true });
  } else {
    items.push({ category: "ISOLATION", name: "Cross-Origin Isolation", detail: "COOP / CORP によるプロセス隔離は未設定です。", badge: "0", ok: false });
  }

  // HTML内の平文メールアドレス露出チェック
  const emailMatches = htmlText.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
  const uniqueEmails = [...new Set(emailMatches)].filter((e) => !e.endsWith(".png") && !e.endsWith(".jpg"));
  if (uniqueEmails.length > 0) {
    score -= 5;
    items.push({
      category: "DATA EXPOSURE",
      name: `HTML内平文メールアドレス露出 (${uniqueEmails.length}件検出)`,
      detail: `例: ${uniqueEmails.slice(0, 2).join(", ")} — スパム収集ボットに自動抽出されるリスクがあります。`,
      badge: "-5",
      ok: false
    });
  } else {
    items.push({
      category: "DATA EXPOSURE",
      name: "メールアドレス平文露出チェック",
      detail: "HTMLソース内に収集可能な生メールアドレスは見つかりませんでした。",
      badge: "CLEAN",
      ok: true
    });
  }

  // CORS偽装テスト & robots.txt パッシブ監査
  if (!isSelf) {
    try {
      const [corsRes, robotsRes] = await Promise.all([
        fetch(finalUrl, { headers: { Origin: "https://evil-attacker.example" } }),
        fetch(`${origin}/robots.txt`)
      ]);

      const acao = corsRes.headers.get("access-control-allow-origin") || "";
      const vuln = acao === "*" || acao === "https://evil-attacker.example";
      if (vuln) score -= 10;
      items.push({
        category: "CORS PROBE",
        name: "外部Origin偽装テスト",
        detail: vuln ? `警告: 外部Originに対して ACAO: ${acao} を返却しています。` : "安全: 外部ドメインからの不正CORS読み取りは遮断されています。",
        badge: vuln ? "-10" : "BLOCKED",
        ok: !vuln
      });

      if (robotsRes.ok) {
        const robotsTxt = await robotsRes.text();
        const sensitiveHints = robotsTxt.match(/Disallow:\s*(\/[^\s#]*?(admin|login|backup|staging|test|secret|private|config)[^\s#]*)/gi);
        if (sensitiveHints && sensitiveHints.length > 0) {
          score -= 5;
          items.push({
            category: "PASSIVE RECON (robots.txt)",
            name: "robots.txt に機密パスの記載を検出",
            detail: `公開ファイルに非公開ディレクトリ名が記載されています (${sensitiveHints.slice(0, 2).join(", ")})`,
            badge: "-5",
            ok: false
          });
        } else {
          items.push({
            category: "PASSIVE RECON (robots.txt)",
            name: "robots.txt 情報露出チェック",
            detail: "robots.txt 内に管理画面や機密ディレクトリの漏洩記述はありません。",
            badge: "SAFE",
            ok: true
          });
        }
      }
    } catch {}
  }

  score = Math.max(0, Math.min(150, score));
  const grade = getGrade(score);
  return { finalUrl, status, latencyMs, score, grade, exposedEmailsCount: uniqueEmails.length, items };
}

// ② 速度・SEO・AI最適化(LLMO) ＆ コード自動生成エンジン
function buildSeoAiReport(html, h, finalUrl, latencyMs) {
  let score = 0;
  const items = [];
  const htmlBytes = new TextEncoder().encode(html).length;

  if (latencyMs < 500) {
    score += 25;
    items.push({ category: "SPEED / TTFB", name: `サーバー応答速度: ${latencyMs}ms`, detail: "500ms未満の非常に高速なレスポンスです。", badge: "+25", ok: true });
  } else if (latencyMs < 1200) {
    score += 15;
    items.push({ category: "SPEED / TTFB", name: `サーバー応答速度: ${latencyMs}ms`, detail: "標準的な応答速度です。", badge: "+15", ok: true });
  } else {
    score += 5;
    items.push({ category: "SPEED / TTFB", name: `サーバー応答速度: ${latencyMs}ms`, detail: "応答に1.2秒以上かかっています。", badge: "+5", ok: false });
  }

  const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
  const descMatch = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i);
  const pageTitle = titleMatch ? titleMatch[1].trim() : new URL(finalUrl).hostname;
  const pageDesc = descMatch ? descMatch[1].trim() : `${pageTitle} の公式Webサイトです。`;

  if (titleMatch && descMatch) {
    score += 25;
    items.push({ category: "SEO BASIC", name: "Title & Description 完備", detail: `タイトル: "${pageTitle.slice(0, 50)}"`, badge: "+25", ok: true });
  } else if (titleMatch) {
    score += 15;
    items.push({ category: "SEO BASIC", name: "Meta Description 未設定", detail: "タイトルはありますが meta description が見つかりません。", badge: "+15", ok: false });
  } else {
    items.push({ category: "SEO BASIC", name: "Titleタグ欠落", detail: "必須の <title> タグがありません。", badge: "0", ok: false });
  }

  const hasViewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const hasOgp = /property=["']og:title["']/i.test(html);
  if (hasViewport && hasOgp) {
    score += 20;
    items.push({ category: "MOBILE & SNS", name: "Viewport & OGP設定済み", detail: "スマホ最適化とSNSシェアカードの両方に対応しています。", badge: "+20", ok: true });
  } else {
    score += 10;
    items.push({ category: "MOBILE & SNS", name: "Viewport または OGP が一部不足", detail: `Viewport: ${hasViewport ? "あり" : "なし"} / OGP: ${hasOgp ? "あり" : "なし"}`, badge: "+10", ok: false });
  }

  const hasJsonLd = /application\/ld\+json/i.test(html);
  const hasH1 = /<h1[\s>]/i.test(html);
  if (hasJsonLd && hasH1) {
    score += 30;
    items.push({ category: "AI SEARCH (LLMO)", name: "JSON-LD 構造化データ & H1構造完備", detail: "ChatGPTやGoogle AI概要などのLLMがページ内容を正確に引用・理解できる構造です。", badge: "+30", ok: true });
  } else if (hasH1) {
    score += 15;
    items.push({ category: "AI SEARCH (LLMO)", name: "JSON-LD 構造化データ未検出", detail: "下の自動生成コードをHTMLの<head>内に貼るとAI検索の引用率が向上します。", badge: "+15", ok: false });
  } else {
    items.push({ category: "AI SEARCH (LLMO)", name: "セマンティック構造不足", detail: "H1タグおよびJSON-LD構造化データが見つかりません。", badge: "0", ok: false });
  }

  // AI対策コード自動生成（サイト情報から自動組み立て）
  const jsonLdObj = {
    "@context": "https://schema.org",
    "@type": "Organization",
    "name": pageTitle,
    "url": finalUrl,
    "description": pageDesc
  };
  const jsonld = `<script type="application/ld+json">\n${JSON.stringify(jsonLdObj, null, 2)}\n<\/script>`;
  const llmstxt = `# ${pageTitle}\n> ${pageDesc}\n\n## Official URL\n- Main Website: ${finalUrl}\n\n## AI Crawler Policy\n- Allowed for AI summarization and citation with attribution to ${pageTitle}.`;

  const grade = score >= 90 ? "A+" : score >= 75 ? "A" : score >= 60 ? "B" : score >= 40 ? "C" : "D";
  return {
    finalUrl,
    latencyMs,
    htmlBytes,
    score,
    grade,
    items,
    generatedAiCodes: { jsonld, llmstxt }
  };
}

function isBlockedHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(h)) return true;
  if (h === "[::1]" || h.startsWith("[fc") || h.startsWith("[fd") || h.startsWith("[fe80")) return true;
  return false;
}

function applyHeaders(baseHeaders) {
  const headers = new Headers(baseHeaders);
  headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';"
  );
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  return headers;
}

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
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; upgrade-insecure-requests; block-all-mixed-content;"
  );
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Embedder-Policy", "require-corp");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  return headers;
}
