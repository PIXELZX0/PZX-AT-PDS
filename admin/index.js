import { $, el, call, start, count, bytes, facts, accountTable } from "/admin/admin.js";

start(async () => {
  const [info, { accounts }] = await Promise.all([
    call("com.pzx.admin.getServerInfo"),
    call("com.pzx.admin.listAccounts", { params: { limit: 5 } })]);
  const { counts: n, settings: s } = info;
  const warnings = [
    !s.jwtSecret && "PDS_JWT_SECRET isn't set, so everyone is signed out when the server restarts.",
    !s.smtp && "Mail isn't set up. Confirmation and password reset codes only go to the server log.",
    !s.inviteRequired && "Anyone can sign up without an invite code.",
    !s.plc && "Running locally: new accounts aren't registered with the PLC directory.",
  ].filter(Boolean);
  $("warnings").hidden = !warnings.length;
  $("warnings").append(...warnings.map(w => el("li", { textContent: w })));
  facts($("counts"), [
    ["Accounts", count(n.accounts)], ["Taken down", count(n.takendown)], ["Records", count(n.records)],
    ["Uploaded files", bytes(n.blobBytes)], ["Open invite codes", count(n.openInvites)]]);
  $("recent").replaceChildren(accounts.length ? accountTable(accounts)
    : el("p", { className: "empty" }, "No accounts yet. ", el("a", { href: "/admin/new-account", textContent: "Create the first one" }), "."));
});
