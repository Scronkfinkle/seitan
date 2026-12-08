// Invite landing page (/i#<invite secret>). Never redeems on load: link
// previewers and chat-app crawlers fetch pages too, and must not burn the
// invite. Only the Join click redeems, then opens /r#<room secret>.
import { inviteId, redeemInvite } from "./room.js";

const $ = (id) => document.getElementById(id);
const k = location.hash.slice(1);

function setError(msg) {
  $("invite-error").textContent = msg ?? "";
  $("invite-error").hidden = !msg;
}

inviteId(k).then(
  () => ($("join").disabled = false),
  () => setError("This invite link is incomplete. Copy the whole link, including the part after #."),
);

$("join").addEventListener("click", async () => {
  setError(null);
  $("join").disabled = true;
  try {
    const secret = await redeemInvite(location.origin, k);
    // Replace, so the spent invite isn't left in history.
    location.replace(`/r#${secret}`);
  } catch (err) {
    if (err.status === 410)
      setError("This invite was already used. If it wasn't you, someone else got it first: ask for a new invite.");
    else if (err.status === 404) setError("This invite has expired (or the room was closed). Ask for a new invite.");
    else {
      setError(`Couldn't join: ${err.message}`);
      $("join").disabled = false;
    }
  }
});
