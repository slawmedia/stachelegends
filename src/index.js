// Stache Legends gatekeeper: only people who scan the QR code (which carries
// the secret key) get in. Shared plain links show the "Nice try" page.
// The key lives in a Cloudflare secret named STACHE_KEY, never in this repo.

const COOKIE = "stache_pass";
const CODE_COOKIE = "stache_code";
// From midnight Central time on Monday, Dec 14, 2026, a code is also required.
// The code lives in the Cloudflare secret STACHE_CODE, never in this repo.
const CODE_REQUIRED_FROM = Date.parse("2026-12-14T06:00:00Z");
const MAX_AGE = 60 * 60 * 24 * 90; // remembered for 90 days on that device

async function passFor(key) {
  const data = new TextEncoder().encode(key + ":witnessed-the-stache");
  const hash = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha(text) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function codePage(showError) {
  return new Response(CODE_HTML.replace("{{ERROR}}", showError ? '<p class="err" role="alert">That\'s not it. Try again.</p>' : ""), {
    status: showError ? 401 : 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow, noarchive, noimageindex",
    },
  });
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function withNoIndex(response) {
  const r = new Response(response.body, response);
  r.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive, noimageindex");
  r.headers.set("Referrer-Policy", "no-referrer");
  return r;
}

const DENIED = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Nice try</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#120d0b;color:#f6efdf;
    font:18px/1.6 system-ui,-apple-system,Segoe UI,sans-serif;text-align:center;padding:24px}
  .stache{width:120px;height:52px;margin:0 auto 18px}
  h1{font:400 clamp(40px,8vw,64px)/1.05 Impact,Anton,sans-serif;margin:0 0 12px;color:#b6f25a;letter-spacing:.01em}
  p{max-width:28em;margin:0 auto 8px;color:#cbbfae}
  small{display:block;margin-top:22px;color:#8a7d6e}
</style></head><body><main>
  <svg class="stache" viewBox="0 0 64 28" aria-hidden="true"><path d="M32 9c-5-7-13-9-20-4C6 9 3 15 0 14c3 9 13 13 22 9 5-2 8-5 10-8 2 3 5 6 10 8 9 4 19 0 22-9-3 1-6-5-12-9-7-5-15-3-20 4z" fill="#c4302a"/></svg>
  <h1>Nice try.</h1>
  <p>This legend can't be passed along by link.</p>
  <p>To witness the stache, you have to scan the stache.</p>
  <small>Ask the family for the QR code.</small>
</main></body></html>`;

const CODE_HTML = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Enter the code</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:#120d0b;color:#f6efdf;
    font:18px/1.6 system-ui,-apple-system,Segoe UI,sans-serif;text-align:center;padding:24px}
  .stache{width:120px;height:52px;margin:0 auto 18px}
  h1{font:400 clamp(36px,7vw,56px)/1.05 Impact,Anton,sans-serif;margin:0 0 10px;color:#b6f25a;letter-spacing:.01em}
  p{max-width:26em;margin:0 auto 18px;color:#cbbfae}
  form{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
  label{position:absolute;left:-9999px}
  input{width:9ch;font:700 28px/1 system-ui,sans-serif;text-align:center;letter-spacing:.2em;padding:12px;border-radius:12px;
    border:2px solid #e5b04a;background:#1d1613;color:#f6efdf}
  button{font:400 22px/1 Impact,Anton,sans-serif;padding:14px 26px;border:0;border-radius:999px;background:#b6f25a;color:#120d0b;cursor:pointer;min-height:52px}
  input:focus-visible,button:focus-visible{outline:3px solid #b6f25a;outline-offset:3px}
  .err{color:#ff8a7a;margin-top:16px}
</style></head><body><main>
  <svg class="stache" viewBox="0 0 64 28" aria-hidden="true"><path d="M32 9c-5-7-13-9-20-4C6 9 3 15 0 14c3 9 13 13 22 9 5-2 8-5 10-8 2 3 5 6 10 8 9 4 19 0 22-9-3 1-6-5-12-9-7-5-15-3-20 4z" fill="#c4302a"/></svg>
  <h1>The legend is guarded.</h1>
  <p>Enter the family code to witness the stache.</p>
  <form method="POST" action="/__code" autocomplete="off">
    <label for="code">Family code</label>
    <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required autofocus>
    <button type="submit">Enter</button>
  </form>
  {{ERROR}}
</main></body></html>`;

function denied() {
  return new Response(DENIED, {
    status: 403,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow, noarchive, noimageindex",
    },
  });
}

export default {
  async fetch(request, env) {
    const key = (env.STACHE_KEY || "").trim();
    const url = new URL(request.url);

    // Setup check (reveals nothing secret): is the key configured?
    if (url.pathname === "/__stache-status") {
      return new Response(
        JSON.stringify({
          keyConfigured: key.length > 0,
          keyLength: key.length,
          codeConfigured: (env.STACHE_CODE || "").trim().length > 0,
          codeRequiredNow: Date.now() >= CODE_REQUIRED_FROM,
        }),
        { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }
      );
    }

    if (!key) return denied(); // fail closed until the secret is set
    const expected = await passFor(key);

    // 1) Arrived from the QR code: hand out the pass, then hide the key
    //    by redirecting to the clean address.
    const given = (url.searchParams.get("key") || "").trim() || (url.searchParams.has("key") ? "" : null);
    if (given !== null) {
      if (given !== key) return denied();
      url.searchParams.delete("key");
      return new Response(null, {
        status: 302,
        headers: {
          Location: url.pathname + (url.search || ""),
          "Set-Cookie": `${COOKIE}=${expected}; Max-Age=${MAX_AGE}; Path=/; HttpOnly; Secure; SameSite=Lax`,
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        },
      });
    }

    // 2) Already scanned on this device: show the site.
    //    Photos and files requested BY the site's own page are also allowed,
    //    even if a phone's QR-scanner browser drops the cookie on image
    //    requests. Browsers mark these "same-origin"; a link opened directly
    //    or shared to someone else is never marked that way.
    const fromOwnPage =
      request.headers.get("Sec-Fetch-Site") === "same-origin" &&
      request.headers.get("Sec-Fetch-Mode") !== "navigate";
    const hasPass = readCookie(request, COOKIE) === expected;

    if (Date.now() >= CODE_REQUIRED_FROM && (hasPass || fromOwnPage)) {
      const code = (env.STACHE_CODE || "").trim();
      if (!code) return denied(); // fail closed if the code secret is missing
      const codePass = await sha(key + ":" + code + ":code-ok");

      // Code form submitted
      if (url.pathname === "/__code" && request.method === "POST") {
        if (!hasPass) return denied();
        const form = await request.formData();
        const tried = String(form.get("code") || "").trim();
        if (tried !== code) {
          await new Promise((r) => setTimeout(r, 900)); // slow down guessing
          return codePage(true);
        }
        return new Response(null, {
          status: 303,
          headers: {
            Location: "/",
            "Set-Cookie": `${CODE_COOKIE}=${codePass}; Max-Age=${MAX_AGE}; Path=/; HttpOnly; Secure; SameSite=Lax`,
            "Cache-Control": "no-store",
          },
        });
      }

      if (readCookie(request, CODE_COOKIE) !== codePass) {
        // Photos and files only load once the code has been entered.
        if (!hasPass) return denied();
        return codePage(false);
      }
      return withNoIndex(await env.ASSETS.fetch(request));
    }

    if (hasPass || fromOwnPage) {
      return withNoIndex(await env.ASSETS.fetch(request));
    }

    // 3) Anyone else (shared plain link): nice try.
    return denied();
  },
};
