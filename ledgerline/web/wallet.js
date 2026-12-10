// The wallet page talks to the API with the session cookie, from the same origin.
// State-changing requests copy the ll_csrf cookie into the X-Ledgerline-CSRF header.

const $ = (id) => document.getElementById(id);
const naira = new Intl.NumberFormat("en-NG", { style: "currency", currency: "NGN" });

function csrfToken() {
  const match = document.cookie.match(/(?:^|; )ll_csrf=([^;]*)/);
  return match ? decodeURIComponent(match[1]) : "";
}

async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (method !== "GET") headers["X-Ledgerline-CSRF"] = csrfToken();
  const res = await fetch(path, { ...options, method, headers, credentials: "same-origin" });
  const body = res.status === 204 ? null : await res.json().catch(() => null);
  if (!res.ok) throw Object.assign(new Error(body?.detail || res.statusText), { status: res.status });
  return body;
}

function show(view) {
  $("login-view").hidden = view !== "login";
  $("wallet-view").hidden = view !== "wallet";
}

async function loadWallet() {
  const [me, accounts] = await Promise.all([api("/api/v2/users/me"), api("/api/v2/accounts")]);
  $("name").textContent = me.full_name;
  $("tier").textContent = me.kyc_tier;
  const rows = accounts.map((a) => {
    const tr = document.createElement("tr");
    const num = document.createElement("td");
    num.textContent = a.number;
    const bal = document.createElement("td");
    bal.className = "num";
    bal.textContent = naira.format(a.balance / 100);
    tr.append(num, bal);
    return tr;
  });
  $("accounts").replaceChildren(...rows);
  show("wallet");
}

async function start() {
  const info = await api("/");
  $("mode").textContent = `${info.mode} mode`;
  $("mode").classList.add(info.mode);
  try {
    await loadWallet();
  } catch {
    show("login");
  }
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  $("login-error").textContent = "";
  try {
    await api("/api/v2/auth/session", {
      method: "POST",
      body: JSON.stringify({ username: form.get("username"), password: form.get("password") }),
    });
    event.target.reset();
    await loadWallet();
  } catch (err) {
    $("login-error").textContent = err.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("/api/v2/auth/session", { method: "DELETE" }).catch(() => {});
  show("login");
});

$("redeem").addEventListener("click", async () => {
  try {
    const r = await api("/api/v2/coupons/redeem", { method: "POST", body: JSON.stringify({ code: "WELCOME500" }) });
    $("redeem-result").textContent = `Credited ${naira.format(r.credited / 100)}.`;
    await loadWallet();
  } catch (err) {
    $("redeem-result").textContent = err.message;
  }
});

start();
