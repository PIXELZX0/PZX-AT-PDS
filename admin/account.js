import { $, el, call, start, on, say, ask, facts, count, files, when, randomPassword, accountStatus } from "/admin/admin.js";

const did = new URLSearchParams(location.search).get("did") || "";
let a;

async function load() {
  const { accounts } = await call("com.pzx.admin.listAccounts", { params: { q: did || "-" } });
  a = accounts.find(x => x.did === did);
  $("detail").hidden = !a;
  if (!a) throw new Error("There's no account with this DID on this server.");
  document.title = a.handle + " · PDS Admin";
  $("handle").textContent = a.handle;
  facts($("facts"), [
    ["Status", accountStatus(a)],
    ["DID", el("code", { textContent: a.did })],
    ["Email", a.email ? a.email + (a.emailConfirmed ? " (confirmed)" : " (not confirmed)") : "None"],
    ["Created", when(a.createdAt)],
    ["Records", count(a.records)],
    ["Uploaded files", files(a.blobs, a.blobBytes)],
    ["Signed-in sessions", count(a.sessions)]]);
  $("down-title").textContent = a.active ? "Take down" : "Restore";
  $("down-text").textContent = a.active
    ? "Blocks sign-in and stops serving the account's content. You can restore it later."
    : "Lets the account sign in again and serves its content.";
  $("down").textContent = a.active ? "Take down" : "Restore account";
  $("down").className = a.active ? "danger" : "";
}

start(async () => {
  await load();
  on($("reset"), async () => {
    if (!await ask({ title: "Reset the password?", text: a.handle + " is signed out everywhere and needs the new password.", action: "Reset password" })) return;
    const password = randomPassword();
    await call("com.atproto.admin.updateAccountPassword", { body: { did, password } });
    await load();
    say("New password for " + a.handle + ". It won't be shown again.", password);
  });
  on($("down"), async () => {
    const applied = a.active;
    if (applied && !await ask({ title: "Take down " + a.handle + "?", text: "They can't sign in and their content stops being served until you restore the account.", action: "Take down" })) return;
    await call("com.atproto.admin.updateSubjectStatus", {
      body: { subject: { $type: "com.atproto.admin.defs#repoRef", did }, takedown: { applied } } });
    await load();
    say(a.handle + (applied ? " is taken down." : " is restored."));
  });
  on($("delete"), async () => {
    if (!await ask({ title: "Delete " + a.handle + "?", text: "All of its records and files on this server are removed for good.", action: "Delete account", type: a.handle })) return;
    await call("com.atproto.admin.deleteAccount", { body: { did } });
    $("detail").hidden = true;
    say(a.handle + " is deleted.");
  });
});
