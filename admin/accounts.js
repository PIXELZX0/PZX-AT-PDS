import { $, el, call, start, on, accountTable } from "/admin/admin.js";

// The search lives in the URL, so reload and the back button keep it.
const url = new URLSearchParams(location.search);
let accounts = [], cursor;

async function load() {
  const params = { limit: 50 };
  for (const k of ["q", "status"]) if (url.get(k)) params[k] = url.get(k);
  if (cursor) params.cursor = cursor;
  const r = await call("com.pzx.admin.listAccounts", { params });
  accounts.push(...r.accounts);
  cursor = r.cursor;
  $("more").hidden = !cursor;
  $("list").replaceChildren(accounts.length ? accountTable(accounts)
    : el("p", { className: "empty", textContent: url.size ? "No accounts match this search." : "No accounts yet." }));
}

start(async () => {
  $("q").value = url.get("q") || "";
  $("status").value = url.get("status") || "";
  on($("more"), load);
  on($("filter"), async () => {
    const p = new URLSearchParams();
    if ($("q").value.trim()) p.set("q", $("q").value.trim());
    if ($("status").value) p.set("status", $("status").value);
    location.assign("/admin/accounts" + (p.size ? "?" + p : ""));
  });
  $("status").onchange = () => $("filter").requestSubmit();
  await load();
});
