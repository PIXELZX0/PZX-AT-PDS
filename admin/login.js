import { $, login, loggedIn, on, fail } from "/admin/admin.js";

// Only ever go back to one of our own pages.
const next = new URLSearchParams(location.search).get("next") || "";
const target = /^\/admin(\/[a-z-]+)?(\?[^#]*)?$/.test(next) && !next.startsWith("/admin/login") ? next : "/admin";

if (loggedIn()) location.replace(target);
$("host").textContent = location.hostname;
on($("login"), async () => {
  try {
    await login($("password").value);
    location.replace(target);
  } catch (e) {
    $("password").select();
    fail(e.status === 401 ? new Error("That password isn't right.") : e);
  }
});
