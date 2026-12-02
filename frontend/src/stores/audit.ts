import { defineStore } from "pinia";
import { audit as api } from "@/api";
import { useAuthStore } from "@/stores/auth";

const POLL_INTERVAL = 60_000;

export const useAuditStore = defineStore("audit", {
  state: (): { unread: number; timer: number | null } => ({
    unread: 0,
    timer: null,
  }),
  actions: {
    async refresh() {
      const authStore = useAuthStore();
      if (!authStore.user?.perm.admin) {
        this.unread = 0;
        return;
      }

      try {
        this.unread = (await api.unread()).unread;
      } catch {
        // Keep the last known count; a transient failure should not clear the
        // badge or spam the console.
      }
    },
    async markSeen() {
      try {
        this.unread = (await api.markSeen()).unread;
      } catch {
        // The log itself loaded, so treat the badge as clear if seeing it
        // could not be recorded.
        this.unread = 0;
      }
    },
    startPolling() {
      if (this.timer !== null) {
        return;
      }
      void this.refresh();
      this.timer = window.setInterval(() => {
        void this.refresh();
      }, POLL_INTERVAL);
    },
    stopPolling() {
      if (this.timer !== null) {
        window.clearInterval(this.timer);
        this.timer = null;
      }
    },
    reset() {
      this.stopPolling();
      this.unread = 0;
    },
  },
});
