import { $, call, start, on, say, facts, count, bytes, files } from "/admin/admin.js";

start(async () => {
  const { did, version, dbBytes, counts: n, settings: s } = await call("com.pzx.admin.getServerInfo");
  facts($("settings"), [
    ["Server DID", did],
    ["Version", version],
    ["Sign-up", s.inviteRequired ? "Invite code required" : "Open to anyone"],
    ["Posting", s.emailConfirmationRequired ? "Needs a confirmed email" : "Allowed without a confirmed email"],
    ["Mail", s.smtp ? "Sent from " + s.mailFrom : "Not set up, codes go to the server log"],
    ["Sign-in secret", s.jwtSecret ? "Set" : "Not set, sign-ins end on restart"],
    ["PLC directory", s.plc || "Off"],
    ["Relays", s.crawlers || "Off"],
    ["AppView", s.appview],
    ["Client address", s.trustProxy ? "From the reverse proxy" : "From the connection"]]);
  facts($("storage"), [
    ["Database", bytes(dbBytes)],
    ["Uploaded files", files(n.blobs, n.blobBytes)],
    ["Records", count(n.records)],
    ["Stream events kept", count(n.events)],
    ["Signed-in sessions", count(n.sessions)]]);
  $("dns").hidden = !s.dnsProvider;
  $("dns-text").textContent = s.dnsProvider
    ? "Handles are published as _atproto TXT records through " + s.dnsProvider + ". Publish them again if records went missing."
    : "Off. Handles are verified over HTTPS instead. Set PDS_DNS_PROVIDER to publish TXT records too.";
  on($("dns"), async () => {
    const r = await call("com.pzx.admin.syncDns", { body: {} });
    say("Publishing " + count(r.queued) + (r.queued === 1 ? " handle" : " handles") + ". The server log shows the result of each.");
  });
});
