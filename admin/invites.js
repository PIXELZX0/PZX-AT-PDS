import { $, el, call, start, on, say, count, when, table, copyButton } from "/admin/admin.js";

let codes = [];

function draw() {
  const shown = codes.filter(c => c.available > 0 || $("all").checked);
  $("list").replaceChildren(shown.length ? table([["Code"], ["Uses left", "num"], ["Created", "wide"], [""]], shown.map(c => {
    const off = c.available < 1, buttons = el("div", { className: "buttons" });
    if (!off) {
      const disable = el("button", { className: "small danger", textContent: "Disable" });
      on(disable, async () => {
        await call("com.atproto.admin.disableInviteCodes", { body: { codes: [c.code] } });
        await load();
        say("Disabled " + c.code + ".");
      });
      buttons.append(copyButton(c.code), disable);
    }
    return [[el("code", { className: off ? "off" : "", textContent: c.code }),
      el("small", { textContent: c.forAccount === "admin" ? "" : "For " + c.forAccount })], count(c.available), when(c.createdAt), buttons];
  })) : el("p", { className: "empty", textContent: codes.length ? "No open invite codes." : "No invite codes yet." }));
}
async function load() {
  ({ codes } = await call("com.atproto.admin.getInviteCodes"));
  draw();
}

start(async () => {
  $("all").onchange = draw;
  on($("create"), async () => {
    const body = { useCount: Number($("uses").value) };
    if ($("for").value.trim()) body.forAccount = $("for").value.trim();
    const { code } = await call("com.atproto.server.createInviteCode", { body });
    $("create").reset();
    await load();
    say("New invite code:", code);
  });
  await load();
});
