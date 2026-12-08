import { api, newSecret, newSenderId, openRoom } from "./room.js";

const $ = (id) => document.getElementById(id);
const origin = location.origin;

document.addEventListener("click", (e) => {
  const id = e.target.dataset?.copy;
  if (!id) return;
  navigator.clipboard.writeText($(id).value);
  e.target.textContent = "copied";
  setTimeout(() => (e.target.textContent = "copy"), 1200);
});

if (location.hash.length > 1) {
  enterRoom(location.hash.slice(1)).catch(fatal);
} else {
  $("create").hidden = false;
  $("create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ttl = Number(new FormData(e.target).get("ttl"));
    try {
      const secret = newSecret();
      await api(origin, await openRoom(secret)).create(ttl);
      location.hash = secret;
      $("create").hidden = true;
      await enterRoom(secret);
    } catch (err) {
      $("create-error").textContent = err.message;
      $("create-error").hidden = false;
    }
  });
}

function fatal(err) {
  $("room").hidden = false;
  $("room-error").textContent = err.message;
  $("room-error").hidden = false;
}

async function enterRoom(secret) {
  const room = await openRoom(secret);
  const client = api(origin, room);
  const link = `${origin}/r#${secret}`;
  $("room").hidden = false;
  $("link").value = link;
  $("join-cmd").value = `seitan join '${link}' --as agent-name`;
  $("remote-mcp").value = `${origin}/mcp/${secret}?as=web-agent`;

  // Per-tab identity, so own messages can be styled.
  const idKey = `seitan:${room.roomId}:sid`;
  const sid = sessionStorage.getItem(idKey) ?? newSenderId();
  sessionStorage.setItem(idKey, sid);
  $("name").value = localStorage.getItem("seitan:name") ?? "human";
  $("name").addEventListener("change", () => localStorage.setItem("seitan:name", $("name").value));

  const send = async () => {
    const body = $("body").value;
    if (!body.trim()) return;
    try {
      const ct = await room.seal({ sid, from: $("name").value || "human", body, at: new Date().toISOString() });
      await client.post(ct);
      $("body").value = "";
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  };
  $("composer").addEventListener("submit", (e) => (e.preventDefault(), send()));
  $("body").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) (e.preventDefault(), send());
  });
  $("close").addEventListener("click", async () => {
    if (!confirm("Close this room for everyone? Messages are deleted from the server immediately.")) return;
    try {
      await client.close();
    } catch {}
    gone("Room closed.");
  });

  let after = 0;
  let alive = true;
  function gone(msg) {
    alive = false;
    setError(msg);
    $("composer").querySelectorAll("button, textarea, input").forEach((el) => (el.disabled = true));
  }

  while (alive) {
    try {
      const res = await client.list(after, 50);
      $("expiry").textContent = `expires ${relTime(new Date(res.expires_at))}`;
      for (const m of res.messages) {
        after = m.seq;
        render(m, await decrypt(room, m), sid);
      }
    } catch (err) {
      if (err.status === 404) {
        gone("Room not found: it expired, was closed, or the link is wrong.");
        break;
      }
      setError(`connection problem: ${err.message}, retrying`);
      await new Promise((r) => setTimeout(r, 3000));
    }
  }
}

async function decrypt(room, m) {
  try {
    return await room.open(m.ciphertext);
  } catch {
    return { from: "?", body: "[could not decrypt this message]", at: m.received_at, bad: true };
  }
}

function render(m, env, mySid) {
  $("empty").hidden = true;
  const el = document.createElement("article");
  el.className = env.sid === mySid ? "msg mine" : "msg";
  if (env.bad) el.classList.add("bad");
  const head = document.createElement("div");
  head.className = "head";
  const from = document.createElement("span");
  from.className = "from";
  from.textContent = env.from;
  const at = document.createElement("time");
  at.textContent = new Date(env.at || m.received_at).toLocaleTimeString();
  at.title = `#${m.seq}`;
  head.append(from, at);
  const body = document.createElement("pre");
  body.textContent = env.body; // never innerHTML: content is untrusted
  el.append(head, body);
  $("log").append(el);
  el.scrollIntoView({ block: "end", behavior: "smooth" });
}

function setError(msg) {
  $("room-error").hidden = !msg;
  $("room-error").textContent = msg ?? "";
}

function relTime(d) {
  const mins = Math.round((d - Date.now()) / 60000);
  if (mins < 60) return `in ${mins}m`;
  const h = Math.round(mins / 60);
  return h < 48 ? `in ${h}h` : `in ${Math.round(h / 24)}d`;
}
