import { $, el, call, start, on, say, randomPassword } from "/admin/admin.js";

start(async () => {
  const server = await call("com.atproto.server.describeServer", { admin: false });
  const domain = server.availableUserDomains[0];
  $("domain").textContent = domain;
  on($("create"), async () => {
    const name = $("name").value.trim().toLowerCase(), password = $("password").value || randomPassword();
    const body = { handle: name.endsWith(domain) ? name : name + domain, password };
    if ($("email").value.trim()) body.email = $("email").value.trim();
    // signup asks for an invite code, so mint one for it and take it back if signup fails
    if (server.inviteCodeRequired)
      body.inviteCode = (await call("com.atproto.server.createInviteCode", { body: { useCount: 1 } })).code;
    const r = await call("com.atproto.server.createAccount", { body, admin: false }).catch(async e => {
      if (body.inviteCode) await call("com.atproto.admin.disableInviteCodes", { body: { codes: [body.inviteCode] } }).catch(() => {});
      throw e;
    });
    $("create").reset();
    say(el("span", {}, "Created ", el("a", { href: "/admin/account?did=" + encodeURIComponent(r.did), textContent: r.handle }),
      ". This password won't be shown again."), password);
  });
});
