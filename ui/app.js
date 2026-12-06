const $ = (id) => document.getElementById(id);
let iceServers = [];
let meName = "";
let maxCall = 6;

function api() {
  if (window.pywebview && window.pywebview.api) return window.pywebview.api;
  return null;
}

function waitApi() {
  return new Promise((resolve) => {
    if (api()) return resolve(api());
    window.addEventListener("pywebviewready", () => resolve(api()), { once: true });
    const t = setInterval(() => {
      if (api()) {
        clearInterval(t);
        resolve(api());
      }
    }, 50);
  });
}

function showBusy(text) {
  $("busy-text").textContent = text || "Working…";
  $("busy").classList.remove("hidden");
}
function hideBusy() {
  $("busy").classList.add("hidden");
}

function setAuthError(msg) {
  $("auth-error").textContent = msg || "";
}

function escapeText(node, text) {
  node.textContent = text == null ? "" : String(text);
}

function renderSnapshot(snap) {
  if (!snap || !snap.authed) {
    $("auth").classList.remove("hidden");
    $("app").classList.add("hidden");
    return;
  }
  $("auth").classList.add("hidden");
  $("app").classList.remove("hidden");
  if (Array.isArray(snap.ice_servers)) iceServers = snap.ice_servers;
  if (snap.username) meName = snap.username;
  if (snap.max_call_participants) maxCall = snap.max_call_participants;
  escapeText($("me-name"), "@" + snap.username);
  escapeText($("me-fp"), snap.fingerprint || "");
  const pill = $("presence");
  pill.textContent = snap.online ? "sealed · online" : "offline";
  pill.classList.toggle("off", !snap.online);
  const migrateBtn = $("btn-migrate-pq");
  if (migrateBtn) {
    migrateBtn.classList.toggle("hidden", !snap.needs_pq_migration);
  }
  const rotateBtn = $("btn-rotate-pq");
  if (rotateBtn) {
    const showRotate = !!snap.can_rotate_pq;
    rotateBtn.classList.toggle("hidden", !showRotate);
    rotateBtn.textContent = snap.pending_rotation
      ? "Retry pending key rotation"
      : "Rotate post-quantum keys";
  }
  refreshPendingOutbox();

  const list = $("chat-list");
  list.replaceChildren();
  (snap.chats || []).forEach((c) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chat-item" + (snap.active && snap.active.id === c.id ? " on" : "");
    const t = document.createElement("div");
    t.className = "t";
    t.textContent = c.type === "group" ? c.title : "@" + c.title;
    const p = document.createElement("div");
    p.className = "p";
    p.textContent = c.preview || (c.type === "group" ? "Encrypted group" : "Safety number " + (c.fingerprint || ""));
    btn.append(t, p);
    btn.addEventListener("click", async () => {
      await api().open_chat(c.id);
      refresh();
    });
    list.append(btn);
  });

  const title = $("thread-title");
  const sub = $("thread-sub");
  const box = $("messages");
  box.replaceChildren();
  if (!snap.active) {
    title.textContent = "Select a chat";
    sub.textContent = "Find a friend by username, then Chat or Call. Group audio is a sealed mesh of up to 6.";
    $("btn-call").classList.add("hidden");
    $("btn-invite").classList.add("hidden");
    renderCallChrome(snap.call);
    return;
  }
  const a = snap.active;
  title.textContent = a.type === "group" ? a.title : "@" + a.title;
  if (a.type === "group") {
    sub.textContent = (a.members || []).map((m) => "@" + m).join(" · ") + " · hidden from the relay · voice mesh up to 6";
  } else {
    sub.textContent = "Safety number " + (a.fingerprint || "") + " · " + (a.members || []).length + " of you";
  }
  $("btn-call").classList.toggle("hidden", !a.can_call);
  $("btn-invite").classList.toggle("hidden", !a.can_invite);
  (a.messages || []).forEach((m) => {
    const el = document.createElement("div");
    el.className = "bubble " + (m.mine ? "me" : "them");
    if (m.file) {
      const row = document.createElement("div");
      row.className = "file-row";
      const label = document.createElement("span");
      label.textContent = "📎 " + m.file.name + " · " + sizeLabel(m.file.size);
      const save = document.createElement("button");
      save.type = "button";
      save.className = "ghost";
      save.textContent = "Save as…";
      save.addEventListener("click", () => saveAttachment(m.file.sha256));
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "ghost";
      copy.textContent = "Copy";
      copy.addEventListener("click", () => copyAttachment(m.file));
      row.append(label, save, copy);
      el.append(row);
      if (looksLikeImage(m.file)) {
        const img = document.createElement("img");
        img.className = "thumb";
        img.alt = m.file.name;
        img.addEventListener("error", () => img.remove());
        loadPreview(m.file, img);
        el.append(img);
      }
    } else if (m.xftp) {
      const row = document.createElement("div");
      row.className = "file-row";
      const label = document.createElement("span");
      label.textContent = "📦 " + m.xftp.name + " · " + sizeLabel(m.xftp.size) + " · large file";
      const save = document.createElement("button");
      save.type = "button";
      save.className = "ghost";
      save.textContent = "Save as…";
      save.addEventListener("click", () => downloadXftp(m.xftp.file_id));
      row.append(label, save);
      el.append(row);
    } else {
      el.append(document.createTextNode(m.text || ""));
      const copyTxt = document.createElement("button");
      copyTxt.type = "button";
      copyTxt.className = "ghost copy-txt";
      copyTxt.textContent = "Copy";
      copyTxt.addEventListener("click", () => copyText(m.text || ""));
      el.append(copyTxt);
    }
    const meta = document.createElement("span");
    meta.className = "meta";
    const when = m.ts ? new Date(m.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    meta.textContent = (m.mine ? "you" : "@" + m.from) + " · " + (m.scheme || "") + (when ? " · " + when : "");
    el.append(meta);
    box.append(el);
  });
  box.scrollTop = box.scrollHeight;
  renderCallChrome(snap.call);
}

async function refresh() {
  const snap = await api().snapshot();
  renderSnapshot(snap);
}

function showLogin() {
  $("tab-login").classList.add("on");
  $("tab-signup").classList.remove("on");
  $("form-login").classList.remove("hidden");
  $("form-signup").classList.add("hidden");
}

function showSignup() {
  $("tab-signup").classList.add("on");
  $("tab-login").classList.remove("on");
  $("form-signup").classList.remove("hidden");
  $("form-login").classList.add("hidden");
}

$("tab-login").addEventListener("click", showLogin);
$("tab-signup").addEventListener("click", showSignup);
$("form-login").addEventListener("submit", (e) => e.preventDefault());
$("form-signup").addEventListener("submit", (e) => e.preventDefault());

let groupModalMode = "create";

function openGroupModal(mode) {
  groupModalMode = mode === "invite" ? "invite" : "create";
  $("group-error").textContent = "";
  if (groupModalMode === "invite") {
    $("group-modal-title").textContent = "Invite to group";
    $("group-title-row").classList.add("hidden");
    $("group-create").textContent = "Invite";
  } else {
    $("group-modal-title").textContent = "New group";
    $("group-title-row").classList.remove("hidden");
    $("group-create").textContent = "Create";
  }
  $("modal").classList.remove("hidden");
}

async function boot() {
  const bridge = await waitApi();

  $("form-login").addEventListener("submit", async (e) => {
    e.preventDefault();
    setAuthError("");
    showBusy("Unlocking keys…");
    const res = await bridge.login($("login-user").value, $("login-pass").value);
    hideBusy();
    if (!res.ok) return setAuthError(res.error);
    await refresh();
  });

    $("form-signup").addEventListener("submit", async (e) => {
    e.preventDefault();
    setAuthError("");
    showBusy("Generating keys…");
    const res = await bridge.signup(
      $("signup-user").value,
      $("signup-pass").value,
      $("signup-pass2").value
    );
    if (!res.ok) {
      hideBusy();
      return setAuthError(res.error);
    }
    if (res.pending) {
      while (true) {
        await new Promise((r) => setTimeout(r, 350));
        const job = await bridge.job_status();
        if (job && job.message) showBusy(job.message);
        if (job && job.status === "done") {
          hideBusy();
          await refresh();
          return;
        }
        if (job && job.status === "error") {
          hideBusy();
          setAuthError(job.error || "Signup failed");
          return;
        }
      }
    }
    hideBusy();
    await refresh();
  });

  $("btn-dm").addEventListener("click", async () => {
    const name = $("find-user").value;
    showBusy("Verifying identity…");
    const res = await bridge.start_dm(name);
    hideBusy();
    if (!res.ok) {
      alert(res.error);
      return;
    }
    $("find-user").value = "";
    await refresh();
  });

  $("btn-find-call").addEventListener("click", async () => {
    const name = $("find-user").value;
    showBusy("Opening a sealed call…");
    const res = await bridge.start_dm(name);
    hideBusy();
    if (!res.ok) {
      alert(res.error);
      return;
    }
    $("find-user").value = "";
    await refresh();
    await startCall();
  });

  const retryAllBtn = $("btn-retry-all-outbox");
  if (retryAllBtn) {
    retryAllBtn.addEventListener("click", async () => {
      showBusy("Retrying pending sends…");
      const out = await bridge.retry_pending_outbox();
      const group = await bridge.retry_pending_group_ops();
      hideBusy();
      const errs = [];
      if (out && !out.ok) errs.push(out.error || "outbox retry failed");
      if (group && !group.ok) errs.push(group.error || "group retry failed");
      if (errs.length) alert(errs.join("\n"));
      await refresh();
    });
  }

  $("btn-migrate-pq").addEventListener("click", async () => {
    const ok = confirm(
      "Upgrade this account to sealed-pq-v1 (ML-DSA / ML-KEM)?\n\n" +
        "Your username stays the same. Contacts must re-verify your new safety number. " +
        "A classical keyfile backup is kept on this device."
    );
    if (!ok) return;
    showBusy("Migrating identity…");
    const res = await bridge.migrate_to_pq("MIGRATE");
    hideBusy();
    if (!res.ok) {
      alert(res.error || "Migration failed");
      return;
    }
    alert(
      "Migrated to post-quantum.\nNew fingerprint: " +
        (res.fingerprint || "") +
        (res.note ? "\n\n" + res.note : "")
    );
    await refresh();
  });

  const rotateBtnEl = $("btn-rotate-pq");
  if (rotateBtnEl) {
    rotateBtnEl.addEventListener("click", async () => {
      const snap = await bridge.snapshot();
      const pending = !!(snap && snap.pending_rotation);
      let scope = "both";
      if (!pending) {
        const choice = (prompt(
          "Rotate sealed-pq-v1 keys.\n\n" +
            "Scope: both (default), sig, or kem.\n" +
            "Contacts must re-verify your new safety number.\n" +
            "SIG/both leaves undelivered sender-signed messages unverifiable under the new directory key.\n" +
            "Unresolved outbox entries are blocked, not deleted.",
          "both"
        ) || "").trim().toLowerCase();
        if (!choice) return;
        if (["both", "sig", "kem"].indexOf(choice) < 0) {
          alert("Scope must be both, sig, or kem");
          return;
        }
        scope = choice;
        const ok = confirm(
          "Type confirmation next. Rotate " + scope + " keys now?\n\n" +
            "Current fingerprint:\n" + (snap.fingerprint || "")
        );
        if (!ok) return;
      } else {
        const ok = confirm(
          "Retry durable pending PQ rotation?\n\n" +
            "Current fingerprint:\n" + (snap.fingerprint || "")
        );
        if (!ok) return;
      }
      showBusy(pending ? "Retrying rotation…" : "Rotating identity…");
      const res = await bridge.rotate_pq_identity(pending ? "RETRY" : "ROTATE", scope);
      hideBusy();
      if (!res.ok) {
        alert((res.error || "Rotation failed") + (res.code ? " [" + res.code + "]" : ""));
        await refresh();
        return;
      }
      alert(
        "Rotated post-quantum identity (" + (res.scope || scope) + ").\n" +
          "New fingerprint:\n" + (res.fingerprint || "") +
          "\n\nContacts must re-verify." +
          (res.note ? "\n\n" + res.note : "")
      );
      await refresh();
    });
  }

  $("btn-group").addEventListener("click", () => openGroupModal("create"));
  $("btn-invite").addEventListener("click", () => openGroupModal("invite"));
  $("group-cancel").addEventListener("click", () => $("modal").classList.add("hidden"));
  $("group-create").addEventListener("click", async () => {
    $("group-error").textContent = "";
    const people = $("group-people").value;
    showBusy("Sealing invites…");
    const res = groupModalMode === "invite"
      ? await bridge.invite_to_group(people)
      : await bridge.create_group($("group-title").value, people);
    hideBusy();
    if (!res.ok) {
      $("group-error").textContent = res.error;
      return;
    }
    $("modal").classList.add("hidden");
    $("group-title").value = "";
    $("group-people").value = "";
    await refresh();
  });

  $("composer").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = $("draft").value;
    const res = await bridge.send(text, (snapshot && snapshot.scheme) || "rsa");
    if (!res.ok) {
      alert(res.error);
      return;
    }
    $("draft").value = "";
    await refresh();
  });

  $("btn-attach").addEventListener("click", () => $("file-input").click());
  $("file-input").addEventListener("change", async () => {
    const files = Array.from(($("file-input").files || []));
    $("file-input").value = "";
    for (const file of files) {
      await sendLocalFile(file);
    }
  });
  wirePasteAndDrop();

  $("btn-call").addEventListener("click", () => startCall());
  $("btn-hangup").addEventListener("click", () => hangup(true));
  $("btn-accept").addEventListener("click", () => acceptCall());
  $("btn-reject").addEventListener("click", () => rejectCall());

  setInterval(async () => {
    if (!api()) return;
    const events = await api().poll();
    let needRefresh = false;
    for (const ev of events || []) {
      if (ev.type === "call") await onCallEvent(ev);
      else needRefresh = true;
    }
    if (needRefresh || (events && events.length)) await refresh();
  }, 400);
}

let callState = null;
let localStream = null;
let mesh = {};
let iceHoldIn = {};
let iceHoldOut = {};

function namesList(names) {
  return (names || []).map((n) => "@" + n).join(", ");
}

function callCaption(call) {
  if (!call) return "";
  const people = call.participants || (call.peer ? [call.peer] : []);
  const others = people.filter((n) => n !== meName);
  const shown = others.length ? namesList(others) : "waiting for others";
  if (call.mode === "group") {
    const n = Math.max(people.length, 1);
    const head = call.title ? call.title + " · " : "";
    if (call.status === "live") return "Sealed group call · " + head + shown + " · " + n + "/" + maxCall;
    return "Calling " + (call.title || "group") + " · " + n + "/" + maxCall + " · mesh audio, relay hears nothing";
  }
  if (call.status === "live") return "Sealed voice call with @" + (call.peer || others[0] || "");
  return "Calling @" + (call.peer || "") + "…";
}

function incomingCaption(call) {
  if (!call) return "";
  if (call.mode === "group") {
    const n = (call.participants || []).length;
    return (
      (call.title ? "“" + call.title + "” · " : "") +
      "@" + (call.initiator || call.from || "someone") +
      " started a group call · " + n + "/" + maxCall +
      " in the call. Mesh audio; the relay never hears you."
    );
  }
  return "@" + (call.peer || call.from || "") + " is calling. Media is peer-to-peer; the relay only sees a sealed signal.";
}

function renderCallChrome(call) {
  const bar = $("call-bar");
  const incoming = $("incoming");
  const active = (call && (call.status === "calling" || call.status === "live"))
    ? call
    : (callState && (callState.status === "calling" || callState.status === "live") ? callState : null);
  if (active) {
    bar.classList.remove("hidden");
    $("call-status").textContent = callCaption(active);
  } else {
    bar.classList.add("hidden");
  }
  const ring = (call && call.status === "ringing")
    ? call
    : (callState && callState.status === "ringing" ? callState : null);
  if (ring) {
    incoming.classList.remove("hidden");
    $("incoming-from").textContent = incomingCaption(ring);
  } else {
    incoming.classList.add("hidden");
  }
}

function attachRemoteAudio(peer, stream) {
  const box = $("remote-audios");
  if (!box) return;
  let el = document.getElementById("remote-audio-" + peer);
  if (!el) {
    el = document.createElement("audio");
    el.id = "remote-audio-" + peer;
    el.autoplay = true;
    el.setAttribute("playsinline", "");
    box.append(el);
  }
  el.srcObject = stream;
  el.play().catch(() => {});
}

function dropPeer(peer, notify) {
  const slot = mesh[peer];
  if (slot && slot.pc) {
    slot.pc.onicecandidate = null;
    slot.pc.ontrack = null;
    slot.pc.onconnectionstatechange = null;
    try {
      slot.pc.close();
    } catch (_e) {
      /* ignore */
    }
  }
  delete mesh[peer];
  delete iceHoldIn[peer];
  delete iceHoldOut[peer];
  const el = document.getElementById("remote-audio-" + peer);
  if (el) el.remove();
  if (notify && callState && callState.id) {
    api().call_signal("hangup", callState.id, null, null, peer);
  }
}

function closeMesh(stopMic) {
  Object.keys(mesh).forEach((peer) => dropPeer(peer, false));
  mesh = {};
  iceHoldIn = {};
  iceHoldOut = {};
  const box = $("remote-audios");
  if (box) box.replaceChildren();
  if (stopMic && localStream) {
    localStream.getTracks().forEach((t) => t.stop());
    localStream = null;
  }
}

function closeMedia() {
  closeMesh(true);
}

function shouldOffer(peer) {
  return Boolean(meName && peer && meName < peer);
}

function flushIceOut() {
  if (!callState) return;
  Object.keys(iceHoldOut).forEach((peer) => {
    (iceHoldOut[peer] || []).forEach((cand) => api().call_signal("ice", callState.id, null, cand, peer));
  });
  iceHoldOut = {};
}

async function flushIceIn(peer) {
  const slot = mesh[peer];
  const queued = iceHoldIn[peer] || [];
  iceHoldIn[peer] = [];
  if (!slot || !slot.pc.remoteDescription) return;
  for (const cand of queued) {
    try {
      await slot.pc.addIceCandidate(cand);
    } catch (_e) {
      /* ignore stale */
    }
  }
}

function ensurePeer(peerName) {
  if (mesh[peerName]) return mesh[peerName];
  const pc = new RTCPeerConnection({ iceServers: iceServers });
  if (localStream) localStream.getTracks().forEach((t) => pc.addTrack(t, localStream));
  pc.onicecandidate = (e) => {
    if (!e.candidate) return;
    const cand = e.candidate.toJSON();
    if (!callState) {
      iceHoldOut[peerName] = iceHoldOut[peerName] || [];
      iceHoldOut[peerName].push(cand);
      return;
    }
    api().call_signal("ice", callState.id, null, cand, peerName);
  };
  pc.ontrack = (e) => {
    attachRemoteAudio(peerName, e.streams[0] || new MediaStream(e.track ? [e.track] : []));
  };
  pc.onconnectionstatechange = () => {
    if (!mesh[peerName] || mesh[peerName].pc !== pc) return;
    if (pc.connectionState === "connected" && callState) {
      callState.status = "live";
      renderCallChrome(callState);
    }
    if (pc.connectionState === "failed") {
      dropPeer(peerName, true);
      if (callState && callState.mode === "group") {
        callState.participants = (callState.participants || []).filter((n) => n !== peerName);
        renderCallChrome(callState);
      } else if (callState) {
        hangup(true);
      }
    }
  };
  mesh[peerName] = { pc };
  return mesh[peerName];
}

async function offerTo(peer) {
  const slot = ensurePeer(peer);
  if (slot.pc.signalingState !== "stable") return;
  const offer = await slot.pc.createOffer();
  await slot.pc.setLocalDescription(offer);
  const res = await api().call_signal("offer", callState.id, slot.pc.localDescription.sdp, null, peer);
  if (!res || !res.ok) throw new Error((res && res.error) || "Could not send offer");
}

async function onRemoteOffer(from, sdp) {
  const slot = ensurePeer(from);
  await slot.pc.setRemoteDescription({ type: "offer", sdp: sdp });
  const answer = await slot.pc.createAnswer();
  await slot.pc.setLocalDescription(answer);
  const res = await api().call_signal("answer", callState.id, slot.pc.localDescription.sdp, null, from);
  if (!res || !res.ok) throw new Error((res && res.error) || "Could not send answer");
  await flushIceIn(from);
}

async function onRemoteAnswer(from, sdp) {
  const slot = mesh[from];
  if (!slot) return;
  await slot.pc.setRemoteDescription({ type: "answer", sdp: sdp });
  await flushIceIn(from);
}

async function onRemoteIce(from, candidate) {
  const slot = mesh[from];
  if (slot && slot.pc.remoteDescription) {
    try {
      await slot.pc.addIceCandidate(candidate);
    } catch (_e) {
      /* ignore */
    }
    return;
  }
  iceHoldIn[from] = iceHoldIn[from] || [];
  iceHoldIn[from].push(candidate);
}

async function startCall() {
  try {
    const snap = await api().snapshot();
    if (snap.username) meName = snap.username;
    if (snap.max_call_participants) maxCall = snap.max_call_participants;
    if (!snap.active || !snap.active.can_call) {
      alert("Open a direct chat or a group to start a sealed audio call.");
      return;
    }
    if (snap.call) {
      alert("Already in a call");
      return;
    }
    localStream = await getMic();
    if (snap.active.type === "group") {
      const res = await api().call_start("");
      if (!res.ok) {
        closeMedia();
        alert(res.error);
        return;
      }
      callState = {
        id: res.call_id,
        mode: "group",
        status: "calling",
        participants: res.participants || [meName],
        title: res.title || snap.active.title,
        initiator: meName,
      };
      renderCallChrome(callState);
      return;
    }
    const peer = (snap.active.members || []).find((m) => m !== snap.username);
    if (!peer) {
      closeMedia();
      alert("No one to call");
      return;
    }
    const slot = ensurePeer(peer);
    const offer = await slot.pc.createOffer();
    await slot.pc.setLocalDescription(offer);
    const res = await api().call_start(slot.pc.localDescription.sdp);
    if (!res.ok) {
      closeMedia();
      alert(res.error);
      return;
    }
    callState = { id: res.call_id, mode: "dm", peer: res.peer || peer, role: "caller", status: "calling" };
    flushIceOut();
    renderCallChrome(callState);
  } catch (err) {
    closeMedia();
    alert(err && err.message ? err.message : String(err));
  }
}

async function acceptGroupCall() {
  try {
    if (!localStream) localStream = await getMic();
    const res = await api().call_join();
    if (!res.ok) {
      closeMedia();
      alert(res.error);
      return;
    }
    callState = {
      id: res.call_id,
      mode: "group",
      status: "live",
      participants: res.participants || (callState && callState.participants) || [meName],
      title: (callState && callState.title) || "",
      initiator: callState && callState.initiator,
    };
    $("incoming").classList.add("hidden");
    renderCallChrome(callState);
    for (const peer of res.peers || []) {
      await onMeshJoin(peer);
    }
  } catch (err) {
    closeMedia();
    alert(err && err.message ? err.message : String(err));
  }
}

async function acceptCall() {
  const snap = await api().snapshot();
  if (snap.username) meName = snap.username;
  const incoming = (callState && callState.status === "ringing") ? callState : (snap.call || null);
  if (!incoming) return;
  if ((incoming.mode || (snap.call && snap.call.mode)) === "group") {
    if (!callState || callState.status !== "ringing") {
      callState = {
        id: incoming.id,
        mode: "group",
        status: "ringing",
        participants: incoming.participants || [],
        title: incoming.title,
        initiator: incoming.initiator,
        from: incoming.initiator,
      };
    }
    await acceptGroupCall();
    return;
  }
  if (!callState || !callState.sdp) {
    if (!snap.call || snap.call.status !== "ringing" || !snap.call.sdp) return;
    callState = {
      id: snap.call.id,
      mode: "dm",
      peer: snap.call.peer,
      role: "callee",
      status: "ringing",
      sdp: snap.call.sdp,
    };
  }
  try {
    localStream = await getMic();
    const slot = ensurePeer(callState.peer);
    await slot.pc.setRemoteDescription({ type: "offer", sdp: callState.sdp });
    const answer = await slot.pc.createAnswer();
    await slot.pc.setLocalDescription(answer);
    const res = await api().call_signal("answer", callState.id, slot.pc.localDescription.sdp, null, callState.peer);
    if (!res.ok) {
      closeMedia();
      alert(res.error);
      return;
    }
    await flushIceIn(callState.peer);
    flushIceOut();
    callState.status = "live";
    $("incoming").classList.add("hidden");
    renderCallChrome(callState);
  } catch (err) {
    closeMedia();
    alert(err && err.message ? err.message : String(err));
  }
}

async function rejectCall() {
  let id = callState && callState.id;
  if (!id) {
    const snap = await api().snapshot();
    if (snap.call && snap.call.id) id = snap.call.id;
  }
  if (id) await api().call_signal("reject", id, null, null, null);
  closeMedia();
  callState = null;
  $("incoming").classList.add("hidden");
  renderCallChrome(null);
}

async function hangup(notify) {
  if (notify && callState) {
    try {
      await api().call_hangup();
    } catch (_e) {
      /* ignore */
    }
  }
  closeMedia();
  callState = null;
  renderCallChrome(null);
}

function rememberGroup(ev) {
  if (!callState) return;
  if (Array.isArray(ev.participants)) callState.participants = ev.participants;
  if (ev.title) callState.title = ev.title;
  if (ev.status) callState.status = ev.status;
}

async function onMeshJoin(from) {
  if (!from || from === meName || !callState) return;
  const parts = callState.participants || [];
  if (!parts.includes(from)) callState.participants = parts.concat([from]);
  renderCallChrome(callState);
  if (callState.status !== "calling" && callState.status !== "live") return;
  if (shouldOffer(from)) {
    try {
      await offerTo(from);
    } catch (_err) {
      dropPeer(from, false);
    }
  } else {
    ensurePeer(from);
  }
}

async function onCallEvent(ev) {
  if (ev.event === "glare") {
    closeMesh(false);
    return;
  }
  if (ev.event === "ring") {
    if (callState && (callState.status === "calling" || callState.status === "live") && !ev.auto_join) return;
    if (!ev.auto_join) closeMedia();
    callState = {
      id: ev.call_id,
      mode: "group",
      status: "ringing",
      participants: ev.participants || [ev.from],
      title: ev.title,
      initiator: ev.initiator || ev.from,
      from: ev.from,
    };
    if (ev.auto_join) {
      await acceptGroupCall();
      return;
    }
    renderCallChrome(callState);
    return;
  }
  if (ev.event === "busy") {
    closeMedia();
    callState = null;
    renderCallChrome(null);
    alert("This call is full (" + maxCall + " people).");
    return;
  }
  if (ev.event === "offer" && ev.mode === "group") {
    if (!callState || ev.call_id !== callState.id) return;
    rememberGroup(ev);
    try {
      await onRemoteOffer(ev.from, ev.sdp);
    } catch (_e) {
      dropPeer(ev.from, true);
    }
    return;
  }
  if (ev.event === "offer") {
    if (callState && (callState.status === "calling" || callState.status === "live")) return;
    closeMedia();
    callState = {
      id: ev.call_id,
      mode: "dm",
      peer: ev.from,
      role: "callee",
      status: "ringing",
      sdp: ev.sdp,
    };
    renderCallChrome(callState);
    return;
  }
  if (!callState || ev.call_id !== callState.id) return;
  if (ev.event === "join") {
    rememberGroup(ev);
    await onMeshJoin(ev.from);
    return;
  }
  if (ev.event === "answer") {
    rememberGroup(ev);
    try {
      await onRemoteAnswer(ev.from || callState.peer, ev.sdp);
    } catch (_e) {
      if (callState.mode === "group") dropPeer(ev.from, true);
      else {
        hangup(true);
        alert("Call failed (bad answer).");
      }
    }
    if (callState) {
      callState.status = "live";
      renderCallChrome(callState);
    }
    return;
  }
  if (ev.event === "ice" && ev.candidate) {
    await onRemoteIce(ev.from || callState.peer, ev.candidate);
    return;
  }
  if (ev.event === "peer-left") {
    dropPeer(ev.from || ev.peer, false);
    rememberGroup(ev);
    renderCallChrome(callState);
    return;
  }
  if (ev.event === "hangup" || ev.event === "reject") {
    if (callState.mode === "group" && ev.from && ev.from !== meName) {
      if (callState.status === "ringing" && Array.isArray(ev.participants) && ev.participants.length === 0) {
        closeMedia();
        callState = null;
        renderCallChrome(null);
        return;
      }
      dropPeer(ev.from, false);
      rememberGroup(ev);
      renderCallChrome(callState);
      return;
    }
    closeMedia();
    callState = null;
    renderCallChrome(null);
  }
}

function readFileB64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("Could not read file"));
    reader.onload = () => {
      const result = String(reader.result || "");
      const comma = result.indexOf(",");
      resolve(comma >= 0 ? result.slice(comma + 1) : result);
    };
    reader.readAsDataURL(file);
  });
}

function looksLikeImage(file) {
  const mime = (file && file.mime) || "";
  const name = (file && file.name) || "";
  return mime.startsWith("image/") || /\.(png|jpe?g|gif|webp|bmp)$/i.test(name);
}

const previewCache = {};

async function loadPreview(file, img) {
  const digest = file.sha256;
  if (previewCache[digest]) {
    img.src = previewCache[digest];
    return;
  }
  try {
    const res = await api().export_file(digest);
    if (!res.ok) return;
    const mime = res.mime && res.mime.startsWith("image/") ? res.mime : "image/png";
    const url = "data:" + mime + ";base64," + res.data;
    previewCache[digest] = url;
    img.src = url;
  } catch (_e) {
    /* ignore */
  }
}

function sizeLabel(n) {
  if (!n) return "";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return Math.round(n / 1024) + " KB";
  if (n < 1024 * 1024 * 1024) {
    const mb = n / (1024 * 1024);
    return (Math.abs(mb - Math.round(mb)) < 0.05 ? Math.round(mb) : mb.toFixed(1)) + " MB";
  }
  const gb = n / (1024 * 1024 * 1024);
  return (Math.abs(gb - Math.round(gb)) < 0.05 ? Math.round(gb) : gb.toFixed(1)) + " GB";
}

async function xftpPushWithReconcile(fileId, dataB64) {
  let push = await api().xftp_push(fileId, dataB64);
  let guard = 0;
  while (push && push.code === "commit_pending" && guard < 8) {
    guard += 1;
    const rec = await api().xftp_reconcile_commit(fileId);
    if (!rec.ok) return rec;
    // Same source slice was not consumed; retry it after reconciliation.
    push = await api().xftp_push(fileId, dataB64);
  }
  return push;
}

async function continueXftpUpload(file, fileId, startOffset) {
  const slice = (await api().snapshot()).xftp_slice || 262144;
  let offset = Number(startOffset) || 0;
  while (offset < file.size) {
    const end = Math.min(offset + slice, file.size);
    const data = await readFileB64(file.slice(offset, end));
    const push = await xftpPushWithReconcile(fileId, data);
    if (!push.ok) {
      return push;
    }
    // Authoritative backend received offset; fall back to local end.
    const next = Number(push.received);
    offset = Number.isFinite(next) ? next : end;
    showBusy("Resuming large file… " + (push.pct || 0) + "%");
  }
  return await api().xftp_finish(fileId);
}

async function streamingRebindAndResume(file, item) {
  const begin = await api().xftp_rebind_begin(item.file_id, file.size);
  if (!begin.ok) return begin;
  if (begin.done) {
    if (begin.resume === "publish") return await api().xftp_finish(item.file_id);
    return await continueXftpUpload(file, item.file_id, Number(item.received || 0));
  }
  const slice = begin.slice || 262144;
  const target = Number(begin.target || item.received || 0);
  let offset = 0;
  while (offset < target) {
    const end = Math.min(offset + slice, target);
    const data = await readFileB64(file.slice(offset, end));
    const step = await api().xftp_rebind_push(item.file_id, data);
    if (!step.ok) return step;
    offset = end;
    showBusy("Verifying source… " + (step.pct || 0) + "%");
  }
  const fin = await api().xftp_rebind_finish(item.file_id);
  if (!fin.ok) return fin;
  return await continueXftpUpload(file, item.file_id, Number(item.received || 0));
}

async function resumePendingXftp(item) {
  if (!item || !item.file_id) return;
  const mode = item.resume || (item.needs_source ? "rebind" : "upload_from_zero");
  if (mode === "unrecoverable") {
    alert("This transfer cannot be recovered safely. Cancel it and start a new upload.");
    return;
  }
  if (mode === "publish") {
    showBusy("Retrying file-offer publication…");
    const fin = await api().xftp_finish(item.file_id);
    hideBusy();
    if (!fin.ok) alert(fin.error || "Publication retry failed");
    await refresh();
    return;
  }
  // Resume existing transfer — never call xftp_begin (that would abandon it).
  const input = document.createElement("input");
  input.type = "file";
  input.style.display = "none";
  document.body.appendChild(input);
  input.addEventListener("change", async () => {
    const file = input.files && input.files[0];
    input.remove();
    if (!file) return;
    if (file.size !== item.size) {
      alert("Selected file size does not match the pending transfer.");
      return;
    }
    showBusy(mode === "rebind" ? "Verifying source for resume…" : "Resuming large file…");
    try {
      let res;
      if (mode === "rebind") {
        res = await streamingRebindAndResume(file, item);
      } else {
        const begin = await api().xftp_rebind_begin(item.file_id, file.size);
        if (!begin.ok) {
          hideBusy();
          alert(begin.error || "Resume failed");
          return;
        }
        res = await continueXftpUpload(file, item.file_id, 0);
      }
      hideBusy();
      if (!res.ok) alert(res.error || "Resume failed");
      await refresh();
    } catch (err) {
      hideBusy();
      alert(String(err));
    }
  });
  input.click();
}

async function refreshPendingOutbox() {
  const panel = $("pending-outbox");
  const list = $("pending-list");
  const title = $("pending-title");
  if (!panel || !list || !api()) return;
  let data;
  let xftp;
  let downloads;
  try {
    data = await api().list_pending_outbox();
    xftp = await api().list_pending_xftp();
    downloads = await api().list_pending_downloads();
  } catch (err) {
    panel.classList.add("hidden");
    return;
  }
  if (!data || !data.ok) {
    panel.classList.add("hidden");
    return;
  }
  const items = data.items || [];
  const groupOps = data.group_ops || [];
  const xftpItems = (xftp && xftp.ok && xftp.items) || [];
  const dlItems = (downloads && downloads.ok && downloads.items) || [];
  if (!items.length && !groupOps.length && !xftpItems.length && !dlItems.length) {
    panel.classList.add("hidden");
    list.replaceChildren();
    return;
  }
  panel.classList.remove("hidden");
  const used = data.bytes || 0;
  const limit = data.limit_bytes || 0;
  title.textContent =
    "Pending sends · " +
    items.length +
    (groupOps.length ? " + " + groupOps.length + " group" : "") +
    (xftpItems.length ? " + " + xftpItems.length + " file" : "") +
    (dlItems.length ? " + " + dlItems.length + " download" : "") +
    (limit ? " · " + sizeLabel(used) + " / " + sizeLabel(limit) : "");
  list.replaceChildren();
  items.forEach((it) => {
    const row = document.createElement("div");
    row.className = "pending-item";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent =
      (it.kind || "message") +
      " → @" +
      (it.recipient || "?") +
      " · " +
      (it.status || "pending") +
      (it.preview ? " · " + String(it.preview).slice(0, 40) : "");
    const actions = document.createElement("div");
    actions.className = "actions";
    const retry = document.createElement("button");
    retry.type = "button";
    retry.className = "ghost";
    retry.textContent = "Retry";
    retry.addEventListener("click", async () => {
      showBusy("Retrying pending send…");
      const res = await api().retry_pending_outbox(it.op_key);
      hideBusy();
      if (!res.ok) alert(res.error || "Retry failed");
      await refresh();
    });
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "danger";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", async () => {
      const res = await api().cancel_pending_outbox(it.op_key);
      if (!res.ok) alert(res.error || "Cancel failed");
      else if (res.remote === "accepted" && res.note) alert(res.note);
      await refresh();
    });
    actions.append(retry, cancel);
    row.append(meta, actions);
    list.append(row);
  });
  groupOps.forEach((op) => {
    const row = document.createElement("div");
    row.className = "pending-item";
    const meta = document.createElement("div");
    meta.className = "meta";
    const pend = (op.pending || []).length;
    const done = (op.done || []).length;
    meta.textContent =
      "group " +
      (op.kind || "message") +
      " · " +
      (op.status || "pending") +
      " · " +
      done +
      " sent / " +
      pend +
      " left" +
      (op.preview ? " · " + String(op.preview).slice(0, 40) : "");
    const actions = document.createElement("div");
    actions.className = "actions";
    const retry = document.createElement("button");
    retry.type = "button";
    retry.className = "ghost";
    retry.textContent = "Retry group";
    retry.addEventListener("click", async () => {
      showBusy("Retrying group delivery…");
      const res = await api().retry_pending_group_ops(op.op_id);
      hideBusy();
      if (!res.ok) alert(res.error || "Group retry failed");
      await refresh();
    });
    actions.append(retry);
    row.append(meta, actions);
    list.append(row);
  });
  xftpItems.forEach((xf) => {
    const row = document.createElement("div");
    row.className = "pending-item";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent =
      "large file · " +
      (xf.name || "file") +
      " · " +
      (xf.publication || "uploading") +
      " · " +
      sizeLabel(xf.received || 0) +
      " / " +
      sizeLabel(xf.size || 0);
    const actions = document.createElement("div");
    actions.className = "actions";
    const resume = document.createElement("button");
    resume.type = "button";
    resume.className = "ghost";
    resume.textContent = xf.needs_source ? "Resume…" : "Continue";
    resume.addEventListener("click", () => resumePendingXftp(xf));
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "danger";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", async () => {
      const res = await api().cancel_pending_xftp(xf.file_id, false);
      if (!res.ok) alert(res.error || "Cancel failed");
      else if (res.note) alert(res.note);
      await refresh();
    });
    actions.append(resume, cancel);
    row.append(meta, actions);
    list.append(row);
  });
  dlItems.forEach((dl) => {
    const row = document.createElement("div");
    row.className = "pending-item";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent =
      "download · " +
      (dl.name || "file") +
      " · " +
      (dl.status || "downloading") +
      " · " +
      sizeLabel(dl.written || 0) +
      " / " +
      sizeLabel(dl.size || 0);
    const actions = document.createElement("div");
    actions.className = "actions";
    const resume = document.createElement("button");
    resume.type = "button";
    resume.className = "ghost";
    resume.textContent = "Resume";
    resume.addEventListener("click", async () => {
      showBusy("Resuming sealed download…");
      const res = await api().resume_xftp_download(dl.download_id);
      hideBusy();
      if (!res.ok) alert(res.error || "Resume failed");
      else alert("Saved to:\n" + res.path);
      await refresh();
    });
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "danger";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", async () => {
      const res = await api().cancel_xftp_download(dl.download_id, true);
      if (!res.ok) alert(res.error || "Cancel failed");
      await refresh();
    });
    actions.append(resume, cancel);
    row.append(meta, actions);
    list.append(row);
  });
}

async function sendLocalFile(file) {
  if (!file) return;
  const snap = await api().snapshot();
  if (!snap.authed || !snap.active) {
    alert("Open a chat first, then drop or paste the file.");
    return;
  }
  // Prefer durable-inline threshold (outbox-budget aware); fall back to max_file_bytes.
  const maxInline = snap.max_inline_file_bytes || snap.max_file_bytes || 0;
  const maxLarge = snap.max_xftp_bytes || 0;
  if (maxLarge && file.size > maxLarge) {
    alert("Attachment too large (max " + sizeLabel(maxLarge) + ")");
    return;
  }
  if (maxInline && file.size > maxInline) {
    await sendXftpFile(file, snap);
    return;
  }
  showBusy("Sealing attachment…");
  try {
    const data = await readFileB64(file);
    const res = await api().send_file(file.name || "attachment", data, file.type || "application/octet-stream", (snapshot && snapshot.scheme) || "rsa");
    hideBusy();
    if (!res.ok) {
      if (res.code === "use_xftp") {
        await sendXftpFile(file, snap);
        return;
      }
      alert(res.error);
    } else await refresh();
  } catch (err) {
    hideBusy();
    alert(String(err));
  }
}

async function sendXftpFile(file, snap) {
  showBusy("Preparing large file…");
  try {
    const begin = await api().xftp_begin(file.name || "attachment", file.size, file.type || "application/octet-stream");
    if (!begin.ok) {
      hideBusy();
      alert(begin.error);
      return;
    }
    const slice = begin.slice || 262144;
    let offset = 0;
    while (offset < file.size) {
      const end = Math.min(offset + slice, file.size);
      const data = await readFileB64(file.slice(offset, end));
      const res = await xftpPushWithReconcile(begin.id, data);
      if (!res.ok) {
        hideBusy();
        alert(res.error);
        return;
      }
      const next = Number(res.received);
      offset = Number.isFinite(next) ? next : end;
      showBusy("Uploading sealed chunks… " + (res.pct || Math.round(100 * offset / file.size)) + "%");
    }
    showBusy("Sending file description…");
    const done = await api().xftp_finish(begin.id);
    hideBusy();
    if (!done.ok) alert(done.error);
    else await refresh();
  } catch (err) {
    hideBusy();
    alert(String(err));
  }
}

async function downloadXftp(fileId) {
  showBusy("Choose where to save, then downloading sealed chunks…");
  let res = await api().download_xftp(fileId);
  hideBusy();
  if (res.cancelled) return;
  if (!res.ok && res.recoverable && res.download_id) {
    const again = confirm(
      (res.error || "Download interrupted") +
        "\n\nResume from the last verified chunk?"
    );
    if (!again) {
      await refresh();
      return;
    }
    showBusy("Resuming sealed download…");
    res = await api().resume_xftp_download(res.download_id);
    hideBusy();
  }
  if (!res.ok) {
    alert(res.error || "Download failed");
    await refresh();
    return;
  }
  alert("Saved to:\n" + res.path + "\n\nFinder will highlight the file.");
  await refresh();
}

function clipHasFiles(transfer) {
  if (!transfer) return false;
  const types = transfer.types ? Array.from(transfer.types) : [];
  return types.includes("Files") || types.includes("application/x-moz-file");
}

function filesFromClipboard(clip) {
  const files = Array.from((clip && clip.files) || []);
  if (files.length || !clip || !clip.items) return files;
  for (const item of clip.items) {
    if (item.kind === "file") {
      const f = item.getAsFile();
      if (f) files.push(f);
    }
  }
  return files;
}

function wirePasteAndDrop() {
  document.addEventListener("paste", async (e) => {
    if ($("app").classList.contains("hidden")) return;
    const clip = e.clipboardData;
    const files = filesFromClipboard(clip);
    if (files.length) {
      e.preventDefault();
      for (const file of files) await sendLocalFile(file);
      return;
    }
    const target = e.target;
    const inField = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA");
    if (inField) return;
    const text = clip ? clip.getData("text/plain") : "";
    if (!text) return;
    e.preventDefault();
    const draft = $("draft");
    draft.value = (draft.value || "") + text;
    draft.focus();
  });

  const hint = $("drop-hint");
  let dragDepth = 0;
  function showDrop(on) {
    if (hint) hint.classList.toggle("hidden", !on);
  }
  document.addEventListener("dragenter", (e) => {
    if (!clipHasFiles(e.dataTransfer)) return;
    e.preventDefault();
    if ($("app").classList.contains("hidden")) return;
    dragDepth += 1;
    showDrop(true);
  });
  document.addEventListener("dragover", (e) => {
    if (!clipHasFiles(e.dataTransfer)) return;
    e.preventDefault();
    try { e.dataTransfer.dropEffect = "copy"; } catch (_e) { /* ignore */ }
  });
  document.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) showDrop(false);
  });
  document.addEventListener("drop", async (e) => {
    dragDepth = 0;
    showDrop(false);
    const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
    if (!files.length) return;
    e.preventDefault();
    if ($("app").classList.contains("hidden")) return;
    for (const file of files) await sendLocalFile(file);
  });
}

async function saveAttachment(digest) {
  showBusy("Choose where to save…");
  const res = await api().save_file(digest);
  hideBusy();
  if (res.cancelled) return;
  if (!res.ok) {
    alert(res.error);
    return;
  }
  alert("Saved to:\n" + res.path + "\n\nFinder will highlight the file.");
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
  } catch (_e) {
    /* fall through */
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  document.body.append(ta);
  ta.select();
  document.execCommand("copy");
  ta.remove();
}

async function copyAttachment(file) {
  showBusy("Copying…");
  try {
    if (looksLikeImage(file) && api().copy_file) {
      const native = await api().copy_file(file.sha256);
      hideBusy();
      if (native.ok) {
        alert("Image copied. Paste it into another app, or back into this chat.");
        return;
      }
    }
    const res = await api().export_file(file.sha256);
    hideBusy();
    if (!res.ok) {
      alert(res.error);
      return;
    }
    const mime = (res.mime && res.mime.startsWith("image/")) ? res.mime : null;
    if (mime && navigator.clipboard && navigator.clipboard.write && window.ClipboardItem) {
      const bin = atob(res.data);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
      await navigator.clipboard.write([new ClipboardItem({ [mime]: new Blob([bytes], { type: mime }) })]);
      alert("Image copied. Paste it anywhere.");
      return;
    }
    alert("Use Save as… to pick a folder, then copy the file from there.");
  } catch (err) {
    hideBusy();
    alert(String(err));
  }
}

async function getMic() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    throw new Error("This window cannot access the microphone");
  }
  return navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true },
    video: false,
  });
}

boot();
