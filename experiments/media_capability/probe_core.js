/**
 * COR-14 media platform capability probes (shared browser / headless logic).
 *
 * Probes API availability only. Does not implement media crypto, SFrame, or
 * per-frame public-key operations. DTLS-SRTP remains the operational media path.
 */
(function (root) {
  "use strict";

  function statusFrom(ok, detail) {
    if (ok === true) return { status: "pass", detail: detail || null };
    if (ok === false) return { status: "fail", detail: detail || null };
    return { status: "unsupported", detail: detail || null };
  }

  async function probeWorker() {
    if (typeof Worker === "undefined") {
      return statusFrom(null, "Worker constructor missing");
    }
    try {
      const src =
        "self.onmessage=function(){self.postMessage({ok:true,env:typeof self});};";
      const blob = new Blob([src], { type: "application/javascript" });
      const url = URL.createObjectURL(blob);
      const worker = new Worker(url);
      const result = await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("Worker timeout")), 3000);
        worker.onmessage = (ev) => {
          clearTimeout(t);
          resolve(ev.data);
        };
        worker.onerror = (err) => {
          clearTimeout(t);
          reject(err);
        };
        worker.postMessage("ping");
      });
      worker.terminate();
      URL.revokeObjectURL(url);
      return statusFrom(Boolean(result && result.ok), JSON.stringify(result));
    } catch (err) {
      return statusFrom(false, String(err && err.message ? err.message : err));
    }
  }

  function probeRtcPeerConnection() {
    const Ctor =
      root.RTCPeerConnection ||
      root.webkitRTCPeerConnection ||
      root.mozRTCPeerConnection;
    if (!Ctor) return statusFrom(null, "RTCPeerConnection missing");
    try {
      const pc = new Ctor({ iceServers: [] });
      const state = pc.connectionState || pc.iceConnectionState || "created";
      pc.close();
      return statusFrom(true, "constructed; state=" + state);
    } catch (err) {
      return statusFrom(false, String(err && err.message ? err.message : err));
    }
  }

  async function probeGetUserMedia(opts) {
    const md = root.navigator && root.navigator.mediaDevices;
    if (!md || typeof md.getUserMedia !== "function") {
      return statusFrom(null, "navigator.mediaDevices.getUserMedia missing");
    }
    try {
      const stream = await md.getUserMedia({
        audio: true,
        video: false,
      });
      const tracks = stream.getAudioTracks().map((t) => t.kind + ":" + t.readyState);
      stream.getTracks().forEach((t) => t.stop());
      return statusFrom(true, "audio tracks=" + tracks.join(","));
    } catch (err) {
      const name = err && err.name ? err.name : "Error";
      const msg = err && err.message ? err.message : String(err);
      // Permission denial is environment policy, not missing API.
      if (name === "NotAllowedError" || name === "SecurityError") {
        return {
          status: "fail",
          detail: name + ": " + msg + " (API present; permission/policy blocked)",
          api_present: true,
        };
      }
      if (opts && opts.allowFakeFailure) {
        return {
          status: "fail",
          detail: name + ": " + msg,
          api_present: true,
        };
      }
      return { status: "fail", detail: name + ": " + msg, api_present: true };
    }
  }

  async function probeEncodedTransforms() {
    const out = {
      RTCRtpScriptTransform: statusFrom(
        typeof root.RTCRtpScriptTransform !== "undefined" ? true : null,
        typeof root.RTCRtpScriptTransform === "undefined"
          ? "RTCRtpScriptTransform missing"
          : "constructor present"
      ),
      createEncodedStreams_sender: { status: "unsupported", detail: null },
      createEncodedStreams_receiver: { status: "unsupported", detail: null },
      transform_property: { status: "unsupported", detail: null },
    };

    const Ctor = root.RTCPeerConnection;
    if (!Ctor) {
      out.createEncodedStreams_sender = statusFrom(null, "no RTCPeerConnection");
      out.createEncodedStreams_receiver = statusFrom(null, "no RTCPeerConnection");
      return out;
    }

    let pc;
    try {
      pc = new Ctor({ iceServers: [] });
      const transceiver = pc.addTransceiver("audio", { direction: "sendrecv" });
      const sender = transceiver.sender;
      const receiver = transceiver.receiver;

      out.transform_property = statusFrom(
        sender && "transform" in sender ? true : null,
        sender && "transform" in sender
          ? "RTCRtpSender.transform present"
          : "RTCRtpSender.transform missing"
      );

      if (sender && typeof sender.createEncodedStreams === "function") {
        try {
          const streams = sender.createEncodedStreams();
          const ok = Boolean(
            streams && streams.readable && streams.writable
          );
          out.createEncodedStreams_sender = statusFrom(
            ok,
            ok ? "readable+writable" : "returned without streams"
          );
        } catch (err) {
          out.createEncodedStreams_sender = statusFrom(
            false,
            String(err && err.message ? err.message : err)
          );
        }
      } else {
        out.createEncodedStreams_sender = statusFrom(
          null,
          "RTCRtpSender.createEncodedStreams missing"
        );
      }

      if (receiver && typeof receiver.createEncodedStreams === "function") {
        try {
          const streams = receiver.createEncodedStreams();
          const ok = Boolean(
            streams && streams.readable && streams.writable
          );
          out.createEncodedStreams_receiver = statusFrom(
            ok,
            ok ? "readable+writable" : "returned without streams"
          );
        } catch (err) {
          out.createEncodedStreams_receiver = statusFrom(
            false,
            String(err && err.message ? err.message : err)
          );
        }
      } else {
        out.createEncodedStreams_receiver = statusFrom(
          null,
          "RTCRtpReceiver.createEncodedStreams missing"
        );
      }
    } catch (err) {
      const msg = String(err && err.message ? err.message : err);
      out.createEncodedStreams_sender = statusFrom(false, msg);
      out.createEncodedStreams_receiver = statusFrom(false, msg);
    } finally {
      if (pc) {
        try {
          pc.close();
        } catch (_e) {
          /* ignore */
        }
      }
    }
    return out;
  }

  function environmentHints() {
    const ua = (root.navigator && root.navigator.userAgent) || "";
    const isWebKit =
      /AppleWebKit/i.test(ua) && !/Chrome\//i.test(ua) && !/Chromium\//i.test(ua);
    const isChrome = /Chrome\//i.test(ua) && !/Edg\//i.test(ua);
    return {
      userAgent: ua,
      platform: (root.navigator && root.navigator.platform) || null,
      language: (root.navigator && root.navigator.language) || null,
      likely_engine: isChrome ? "blink" : isWebKit ? "webkit" : "unknown",
      isSecureContext: Boolean(root.isSecureContext),
    };
  }

  async function runAll(opts) {
    const encoded = await probeEncodedTransforms();
    return {
      schema: "sealed-media-capability-v1",
      probed_at: new Date().toISOString(),
      environment: environmentHints(),
      probes: {
        RTCPeerConnection: probeRtcPeerConnection(),
        getUserMedia: await probeGetUserMedia(opts || {}),
        Worker: await probeWorker(),
        RTCRtpScriptTransform: encoded.RTCRtpScriptTransform,
        RTCRtpSender_transform: encoded.transform_property,
        createEncodedStreams_sender: encoded.createEncodedStreams_sender,
        createEncodedStreams_receiver: encoded.createEncodedStreams_receiver,
      },
    };
  }

  root.SealedMediaCapabilityProbe = { runAll: runAll, statusFrom: statusFrom };
})(typeof globalThis !== "undefined" ? globalThis : window);
