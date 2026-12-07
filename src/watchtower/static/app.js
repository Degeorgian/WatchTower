const TOKEN_STORAGE_KEY = "watchtower_jwt_token";

function watchtowerApp() {
  return {
    // Auth state
    token: localStorage.getItem(TOKEN_STORAGE_KEY) || "",
    user: null,
    authMode: "login",
    authForm: {
      email: "",
      password: "",
    },
    authLoading: false,
    authError: "",

    // API key modal / banner state
    apiKeyLoading: false,
    rotatedApiKey: "",
    copiedTarget: "",

    // Global banner / toast feedback
    toastMessage: "",
    toastType: "info",
    toastTimer: null,

    // Watches state
    watches: [],
    watchesLoading: false,
    createOpen: true,
    createLoading: false,
    createError: "",
    createForm: {
      name: "",
      url: "",
      css_selector: "",
      check_interval_seconds: 60,
      webhook_url: "",
      use_demo_sink: true,
    },
    lastCreatedWatch: null,

    // Inspector drawer state
    selectedWatch: null,
    inspectorTab: "snapshots",
    inspectorLoading: false,
    showSecret: false,
    snapshots: [],
    runs: [],
    deliveries: [],
    sinkReceipts: [],
    sinkLoading: false,

    async init() {
      if (this.token) {
        const ok = await this.loadCurrentUser();
        if (ok) {
          await this.loadWatches();
        }
      }
    },

    notify(message, type = "info") {
      this.toastMessage = message;
      this.toastType = type;
      if (this.toastTimer) {
        clearTimeout(this.toastTimer);
      }
      this.toastTimer = setTimeout(() => {
        this.toastMessage = "";
      }, 4500);
    },

    async apiFetch(path, options = {}) {
      const headers = Object.assign(
        { Accept: "application/json" },
        options.headers || {}
      );
      if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
      if (this.token) {
        headers.Authorization = `Bearer ${this.token}`;
      }

      const response = await fetch(path, {
        ...options,
        headers,
      });

      if (response.status === 401 && this.token && !path.startsWith("/auth/login")) {
        this.logout("Session expired. Please sign in again.");
        throw new Error("Session expired");
      }

      if (response.status === 204) {
        return null;
      }

      let payload = null;
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        payload = await response.json();
      } else {
        payload = await response.text();
      }

      if (!response.ok) {
        let detail = `Request failed (${response.status})`;
        if (payload && typeof payload === "object") {
          if (typeof payload.detail === "string") {
            detail = payload.detail;
          } else if (Array.isArray(payload.detail) && payload.detail.length > 0) {
            detail = payload.detail
              .map((err) => {
                const loc = Array.isArray(err.loc) ? err.loc.slice(1).join(".") : "";
                return loc ? `${loc}: ${err.msg}` : err.msg;
              })
              .join("; ");
          }
        }
        throw new Error(detail);
      }

      return payload;
    },

    async loadCurrentUser() {
      try {
        this.user = await this.apiFetch("/auth/me");
        return true;
      } catch {
        this.user = null;
        return false;
      }
    },

    async submitAuth() {
      this.authError = "";
      this.authLoading = true;
      try {
        const email = this.authForm.email.trim();
        const password = this.authForm.password;
        if (this.authMode === "register") {
          await this.apiFetch("/auth/register", {
            method: "POST",
            body: JSON.stringify({ email, password }),
          });
        }
        const tokenResp = await this.apiFetch("/auth/login", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        this.token = tokenResp.access_token;
        localStorage.setItem(TOKEN_STORAGE_KEY, this.token);
        this.authForm.password = "";
        await this.loadCurrentUser();
        await this.loadWatches();
        this.notify(
          this.authMode === "register" ? "Account created and signed in." : "Signed in.",
          "success"
        );
      } catch (err) {
        this.authError = err instanceof Error ? err.message : "Authentication failed";
      } finally {
        this.authLoading = false;
      }
    },

    logout(message = "Signed out.") {
      this.token = "";
      this.user = null;
      this.watches = [];
      this.selectedWatch = null;
      this.rotatedApiKey = "";
      this.lastCreatedWatch = null;
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      if (message) {
        this.notify(message, "info");
      }
    },

    async rotateApiKey() {
      this.apiKeyLoading = true;
      try {
        const data = await this.apiFetch("/auth/api-key/rotate", {
          method: "POST",
        });
        this.rotatedApiKey = data.api_key;
        this.notify("New API key generated. Copy it now—it will only be shown once.", "success");
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Failed to rotate API key", "error");
      } finally {
        this.apiKeyLoading = false;
      }
    },

    async copyText(text, targetKey) {
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        this.copiedTarget = targetKey;
        setTimeout(() => {
          if (this.copiedTarget === targetKey) {
            this.copiedTarget = "";
          }
        }, 2000);
      } catch {
        this.notify("Clipboard copy failed. Select and copy manually.", "error");
      }
    },

    async loadWatches() {
      this.watchesLoading = true;
      try {
        this.watches = await this.apiFetch("/watches");
        if (this.selectedWatch) {
          const refreshed = this.watches.find((w) => w.id === this.selectedWatch.id);
          if (refreshed) {
            this.selectedWatch = refreshed;
          } else {
            this.selectedWatch = null;
          }
        }
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Failed to load watches", "error");
      } finally {
        this.watchesLoading = false;
      }
    },

    deriveNameFromUrl(urlStr) {
      try {
        const parsed = new URL(urlStr);
        return parsed.hostname + (parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "");
      } catch {
        return "Monitored Page";
      }
    },

    async createWatch() {
      this.createError = "";
      this.createLoading = true;
      try {
        const url = this.createForm.url.trim();
        const name = this.createForm.name.trim() || this.deriveNameFromUrl(url);
        const cssSelector = this.createForm.css_selector.trim() || null;
        const interval = Number(this.createForm.check_interval_seconds) || 60;
        const customWebhook = this.createForm.use_demo_sink
          ? null
          : this.createForm.webhook_url.trim() || null;

        let created = await this.apiFetch("/watches", {
          method: "POST",
          body: JSON.stringify({
            name,
            url,
            css_selector: cssSelector,
            check_interval_seconds: interval,
            webhook_url: customWebhook,
          }),
        });

        if (this.createForm.use_demo_sink) {
          const sinkUrl = `${window.location.origin}/demo/webhook-sink/${created.id}`;
          created = await this.apiFetch(`/watches/${created.id}`, {
            method: "PATCH",
            body: JSON.stringify({ webhook_url: sinkUrl }),
          });
        }

        this.lastCreatedWatch = created;
        this.createForm = {
          name: "",
          url: "",
          css_selector: "",
          check_interval_seconds: 60,
          webhook_url: "",
          use_demo_sink: this.createForm.use_demo_sink,
        };
        await this.loadWatches();
        this.notify(`Created watch "${created.name}".`, "success");
      } catch (err) {
        this.createError = err instanceof Error ? err.message : "Failed to create watch";
      } finally {
        this.createLoading = false;
      }
    },

    async triggerWatch(watch) {
      try {
        const updated = await this.apiFetch(`/watches/${watch.id}/trigger`, {
          method: "POST",
        });
        this.replaceWatchInList(updated);
        this.notify(`Queued immediate check for "${watch.name}".`, "success");
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Trigger failed", "error");
      }
    },

    async toggleWatchActive(watch) {
      try {
        const updated = await this.apiFetch(`/watches/${watch.id}`, {
          method: "PATCH",
          body: JSON.stringify({ is_active: !watch.is_active }),
        });
        this.replaceWatchInList(updated);
        this.notify(
          updated.is_active ? `Resumed "${updated.name}".` : `Paused "${updated.name}".`,
          "info"
        );
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Update failed", "error");
      }
    },

    async setWatchToDemoSink(watch) {
      try {
        const sinkUrl = `${window.location.origin}/demo/webhook-sink/${watch.id}`;
        const updated = await this.apiFetch(`/watches/${watch.id}`, {
          method: "PATCH",
          body: JSON.stringify({ webhook_url: sinkUrl }),
        });
        this.replaceWatchInList(updated);
        await this.loadSinkReceipts(updated.id);
        this.notify("Watch webhook pointed to the built-in Demo Sink.", "success");
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Failed to set demo sink", "error");
      }
    },

    async deleteWatch(watch) {
      try {
        await this.apiFetch(`/watches/${watch.id}`, {
          method: "DELETE",
        });
        this.watches = this.watches.filter((w) => w.id !== watch.id);
        if (this.selectedWatch && this.selectedWatch.id === watch.id) {
          this.selectedWatch = null;
        }
        if (this.lastCreatedWatch && this.lastCreatedWatch.id === watch.id) {
          this.lastCreatedWatch = null;
        }
        this.notify(`Deleted watch "${watch.name}".`, "info");
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Delete failed", "error");
      }
    },

    replaceWatchInList(updated) {
      this.watches = this.watches.map((w) => (w.id === updated.id ? updated : w));
      if (this.selectedWatch && this.selectedWatch.id === updated.id) {
        this.selectedWatch = updated;
      }
    },

    async inspectWatch(watch) {
      this.selectedWatch = watch;
      this.showSecret = false;
      await this.refreshInspector();
    },

    closeInspector() {
      this.selectedWatch = null;
      this.snapshots = [];
      this.runs = [];
      this.deliveries = [];
      this.sinkReceipts = [];
    },

    async refreshInspector() {
      if (!this.selectedWatch) return;
      const watchId = this.selectedWatch.id;
      this.inspectorLoading = true;
      try {
        const [snapshots, runs, deliveries] = await Promise.all([
          this.apiFetch(`/watches/${watchId}/snapshots`),
          this.apiFetch(`/watches/${watchId}/runs`),
          this.apiFetch(`/watches/${watchId}/deliveries`),
        ]);
        this.snapshots = snapshots || [];
        this.runs = runs || [];
        this.deliveries = deliveries || [];
        if (this.usesDemoSink(this.selectedWatch)) {
          await this.loadSinkReceipts(watchId);
        } else {
          this.sinkReceipts = [];
        }
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Failed to load watch details", "error");
      } finally {
        this.inspectorLoading = false;
      }
    },

    async loadSinkReceipts(watchId) {
      this.sinkLoading = true;
      try {
        this.sinkReceipts = (await this.apiFetch(`/demo/webhook-sink/${watchId}`)) || [];
      } catch {
        this.sinkReceipts = [];
      } finally {
        this.sinkLoading = false;
      }
    },

    async replayDelivery(delivery) {
      try {
        await this.apiFetch(`/deliveries/${delivery.id}/replay`, {
          method: "POST",
        });
        this.notify("Webhook delivery queued for replay.", "success");
        await this.refreshInspector();
      } catch (err) {
        this.notify(err instanceof Error ? err.message : "Replay failed", "error");
      }
    },

    usesDemoSink(watch) {
      if (!watch || !watch.webhook_url) return false;
      return watch.webhook_url.includes(`/demo/webhook-sink/${watch.id}`);
    },

    safeHref(url) {
      if (typeof url !== "string") return "#";
      const trimmed = url.trim();
      if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
        return trimmed;
      }
      return "#";
    },

    formatTime(iso) {
      if (!iso) return "—";
      const date = new Date(iso);
      if (Number.isNaN(date.getTime())) return iso;
      return date.toLocaleString();
    },

    shortHash(hash) {
      if (!hash) return "—";
      return hash.slice(0, 12);
    },

    splitDiffLines(diffText) {
      if (!diffText) return [];
      return diffText.split("\n");
    },

    diffLineClass(line) {
      if (line.startsWith("@@")) {
        return "text-sky-400 bg-sky-950/50";
      }
      if (line.startsWith("+++") || line.startsWith("---")) {
        return "text-slate-400 font-semibold";
      }
      if (line.startsWith("+")) {
        return "text-emerald-300 bg-emerald-950/40";
      }
      if (line.startsWith("-")) {
        return "text-rose-300 bg-rose-950/40";
      }
      return "text-slate-300";
    },

    statusBadgeClass(status) {
      switch (status) {
        case "delivered":
        case "changed":
        case "baseline":
          return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
        case "unchanged":
          return "bg-slate-700/60 text-slate-300 border-slate-600";
        case "pending":
          return "bg-amber-500/15 text-amber-300 border-amber-500/30";
        case "error":
        case "failed":
        case "dead":
          return "bg-rose-500/15 text-rose-300 border-rose-500/30";
        default:
          return "bg-slate-800 text-slate-300 border-slate-700";
      }
    },

    formatJson(obj) {
      try {
        return JSON.stringify(obj, null, 2);
      } catch {
        return String(obj);
      }
    },
  };
}
