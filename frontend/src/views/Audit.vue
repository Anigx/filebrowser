<template>
  <header-bar showMenu showLogo />

  <div class="dashboard audit">
    <div class="card">
      <div class="card-title">
        <h2>{{ t("audit.title") }}</h2>
        <div class="audit-title-actions">
          <span v-if="!loading && !error" class="audit-total">
            {{ t("audit.totalEntries", { total }) }}
          </span>
          <button
            class="button button--flat audit-export"
            :disabled="exporting"
            :aria-label="
              exporting ? t('audit.exporting') : t('audit.exportCsv')
            "
            @click="exportCsv"
          >
            <i class="material-icons" aria-hidden="true">{{
              exporting ? "hourglass_top" : "download"
            }}</i>
            {{ exporting ? t("audit.exporting") : t("audit.exportCsv") }}
          </button>
        </div>
      </div>

      <p v-if="exportError" class="audit-export-error">
        <i class="material-icons">error_outline</i>
        {{ t("audit.exportError") }}
      </p>

      <div class="audit-filters">
        <label class="audit-field audit-field--search">
          <span>{{ t("audit.search") }}</span>
          <input
            v-model="q"
            class="input"
            type="search"
            :placeholder="t('audit.searchPlaceholder')"
          />
        </label>

        <label class="audit-field">
          <span>{{ t("audit.action") }}</span>
          <select v-model="action" class="input">
            <option value="">{{ t("audit.allActions") }}</option>
            <option v-for="item in actions" :key="item" :value="item">
              {{ actionLabel(item) }}
            </option>
          </select>
        </label>

        <label class="audit-field">
          <span>{{ t("audit.user") }}</span>
          <select v-model="userFilter" class="input">
            <option value="">{{ t("audit.allUsers") }}</option>
            <option
              v-for="item in users"
              :key="item.id"
              :value="String(item.id)"
            >
              {{ item.username }}
            </option>
          </select>
        </label>

        <label class="audit-field">
          <span>{{ t("audit.from") }}</span>
          <input v-model="from" class="input" type="date" />
        </label>

        <label class="audit-field">
          <span>{{ t("audit.to") }}</span>
          <input v-model="to" class="input" type="date" />
        </label>

        <button
          class="button button--flat button--grey audit-reset"
          @click="reset"
        >
          {{ t("audit.reset") }}
        </button>
      </div>

      <div v-if="loading" class="audit-state">
        <div class="spinner">
          <div class="bounce1"></div>
          <div class="bounce2"></div>
          <div class="bounce3"></div>
        </div>
        <span>{{ t("audit.loading") }}</span>
      </div>

      <div v-else-if="error" class="audit-state audit-state--error">
        <i class="material-icons">error_outline</i>
        <span>{{ t("audit.error") }}</span>
        <button class="button button--flat" @click="load">
          {{ t("audit.retry") }}
        </button>
      </div>

      <div v-else-if="entries.length === 0" class="audit-state">
        <i class="material-icons">history_toggle_off</i>
        <span>{{ t("audit.empty") }}</span>
      </div>

      <template v-else>
        <div class="card-content full audit-table-wrap">
          <table class="audit-table">
            <thead>
              <tr>
                <th class="audit-expand-col"></th>
                <th>{{ t("audit.time") }}</th>
                <th>{{ t("audit.user") }}</th>
                <th>{{ t("audit.action") }}</th>
                <th>{{ t("audit.path") }}</th>
                <th>{{ t("audit.ip") }}</th>
                <th>{{ t("audit.status") }}</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="entry in entries" :key="entry.id">
                <tr
                  class="audit-row"
                  tabindex="0"
                  @click="toggle(entry.id)"
                  @keydown.enter.prevent="toggle(entry.id)"
                  @keydown.space.prevent="toggle(entry.id)"
                >
                  <td class="audit-expand-col" data-label="">
                    <i class="material-icons">{{
                      expanded.has(entry.id) ? "expand_more" : "chevron_right"
                    }}</i>
                  </td>
                  <td :data-label="t('audit.time')">
                    {{ formatTime(entry.time) }}
                  </td>
                  <td :data-label="t('audit.user')">
                    {{ entry.username || "—" }}
                  </td>
                  <td :data-label="t('audit.action')">
                    <span
                      :class="['audit-badge', 'audit-action-' + entry.action]"
                    >
                      {{ actionLabel(entry.action) }}
                    </span>
                  </td>
                  <td class="audit-path" :data-label="t('audit.path')">
                    <span class="audit-path-text">{{ entry.path }}</span>
                  </td>
                  <td class="audit-ip" :data-label="t('audit.ip')">
                    {{ entry.ip || "—" }}
                  </td>
                  <td :data-label="t('audit.status')">
                    <span
                      :class="[
                        'audit-status',
                        entry.success
                          ? 'audit-status--ok'
                          : 'audit-status--fail',
                      ]"
                    >
                      {{
                        entry.success ? t("audit.success") : t("audit.failure")
                      }}
                    </span>
                  </td>
                </tr>

                <tr v-if="expanded.has(entry.id)" class="audit-detail">
                  <td colspan="7">
                    <dl class="audit-detail-grid">
                      <div>
                        <dt>{{ t("audit.userAgent") }}</dt>
                        <dd>{{ entry.userAgent || "—" }}</dd>
                      </div>
                      <div>
                        <dt>{{ t("audit.method") }}</dt>
                        <dd>{{ entry.method || "—" }}</dd>
                      </div>
                      <div>
                        <dt>{{ t("audit.requestPath") }}</dt>
                        <dd>{{ entry.requestPath || "—" }}</dd>
                      </div>
                      <div>
                        <dt>{{ t("audit.size") }}</dt>
                        <dd>{{ formatSize(entry.size) }}</dd>
                      </div>
                      <div>
                        <dt>{{ t("audit.destination") }}</dt>
                        <dd>{{ entry.destination || "—" }}</dd>
                      </div>
                      <div>
                        <dt>{{ t("audit.shareId") }}</dt>
                        <dd>{{ entry.shareId || "—" }}</dd>
                      </div>
                    </dl>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>

        <div class="audit-pagination">
          <label class="audit-field audit-field--size">
            <span>{{ t("audit.perPage") }}</span>
            <select v-model.number="perPage" class="input">
              <option :value="10">10</option>
              <option :value="25">25</option>
              <option :value="50">50</option>
              <option :value="100">100</option>
            </select>
          </label>

          <div class="audit-page-controls">
            <button
              class="button button--flat button--grey"
              :disabled="page <= 1"
              @click="goTo(page - 1)"
            >
              <i class="material-icons">navigate_before</i>
              {{ t("audit.previous") }}
            </button>
            <span class="audit-page-label">
              {{ t("audit.pageOf", { page, pages: totalPages }) }}
            </span>
            <button
              class="button button--flat button--grey"
              :disabled="page >= totalPages"
              @click="goTo(page + 1)"
            >
              {{ t("audit.next") }}
              <i class="material-icons">navigate_next</i>
            </button>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import HeaderBar from "@/components/header/HeaderBar.vue";
import { audit as api, users as usersApi } from "@/api";
import type { StatusError } from "@/api/utils";
import { useAuditStore } from "@/stores/audit";
import dayjs from "dayjs";
import prettyBytes from "pretty-bytes";
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const auditStore = useAuditStore();

const actions = [
  "upload",
  "download",
  "mkdir",
  "rename",
  "copy",
  "delete",
  "login",
  "logout",
  "user-update",
];

const entries = ref<IAuditEntry[]>([]);
const users = ref<IUser[]>([]);
const total = ref(0);
const page = ref(1);
const perPage = ref(25);
const q = ref("");
const action = ref("");
const userFilter = ref("");
const from = ref("");
const to = ref("");
const loading = ref(false);
const error = ref<StatusError | null>(null);
const exporting = ref(false);
const exportError = ref(false);
const expanded = ref(new Set<number>());

let searchTimer: number | undefined;

const totalPages = computed(() =>
  Math.max(1, Math.ceil(total.value / perPage.value))
);

async function load() {
  loading.value = true;
  error.value = null;

  try {
    const result = await api.list({
      page: page.value,
      perPage: perPage.value,
      q: q.value.trim() || undefined,
      action: action.value || undefined,
      user: userFilter.value || undefined,
      from: from.value || undefined,
      to: to.value || undefined,
    });

    entries.value = result.entries;
    total.value = result.total;

    if (entries.value.length === 0 && total.value > 0 && page.value > 1) {
      page.value = Math.max(1, Math.ceil(total.value / perPage.value));
      await load();
    }
  } catch (err) {
    entries.value = [];
    total.value = 0;
    if (err instanceof Error) {
      error.value = err as StatusError;
    }
  } finally {
    loading.value = false;
  }
}

function goTo(nextPage: number) {
  if (nextPage < 1 || nextPage > totalPages.value || nextPage === page.value) {
    return;
  }
  page.value = nextPage;
  load();
}

function reset() {
  q.value = "";
  action.value = "";
  userFilter.value = "";
  from.value = "";
  to.value = "";
  page.value = 1;
  load();
}

async function exportCsv() {
  if (exporting.value) {
    return;
  }

  exporting.value = true;
  exportError.value = false;

  try {
    const { blob, filename } = await api.exportCSV({
      q: q.value.trim() || undefined,
      action: action.value || undefined,
      user: userFilter.value || undefined,
      from: from.value || undefined,
      to: to.value || undefined,
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  } catch {
    exportError.value = true;
  } finally {
    exporting.value = false;
  }
}

function toggle(id: number) {
  const next = new Set(expanded.value);
  if (next.has(id)) {
    next.delete(id);
  } else {
    next.add(id);
  }
  expanded.value = next;
}

function actionLabel(value: string) {
  const key = `audit.actions.${value}`;
  const translated = t(key);
  return translated === key ? value : translated;
}

function formatTime(value: string) {
  return dayjs(value).format("L LT");
}

function formatSize(value?: number | null) {
  return value === undefined || value === null ? "—" : prettyBytes(value);
}

watch(q, () => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(() => {
    page.value = 1;
    load();
  }, 300);
});

watch([action, userFilter, from, to], () => {
  page.value = 1;
  load();
});

watch(perPage, () => {
  page.value = 1;
  load();
});

onMounted(async () => {
  try {
    users.value = await usersApi.getAll();
  } catch {
    // The user filter is optional; leave it empty if the list is unavailable.
  }
  await load();
  // Opening the view marks everything currently stored as seen, clearing the
  // sidebar badge.
  void auditStore.markSeen();
});

onBeforeUnmount(() => {
  window.clearTimeout(searchTimer);
});
</script>

<style scoped>
.audit .card {
  overflow: visible;
}

.audit-title-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 0.75em;
  flex-wrap: wrap;
  margin-left: 1em;
}

.audit-total {
  align-self: center;
  color: var(--textPrimary);
  font-size: 0.8em;
  white-space: nowrap;
}

.audit-export {
  display: inline-flex;
  align-items: center;
  gap: 0.25em;
  white-space: nowrap;
}

.audit-export i {
  font-size: 1.15em;
}

.audit-export:disabled {
  opacity: 0.6;
  cursor: wait;
}

.audit-export-error {
  display: flex;
  align-items: center;
  gap: 0.4em;
  margin: 0 1em 1em;
  color: var(--red);
  font-size: 0.85em;
}

.audit-export-error i {
  font-size: 1.2em;
}

.audit-filters {
  display: grid;
  grid-template-columns: minmax(12em, 2fr) repeat(4, minmax(8em, 1fr)) auto;
  gap: 0.75em;
  align-items: end;
  padding: 0 1em 1em;
}

.audit-field {
  display: flex;
  flex-direction: column;
  gap: 0.25em;
  min-width: 0;
}

.audit-field > span {
  color: var(--textPrimary);
  font-size: 0.8em;
  font-weight: 500;
}

.audit-field .input {
  width: 100%;
}

.audit-field--size {
  width: 5.5em;
}

.audit-reset {
  align-self: end;
  white-space: nowrap;
}

.audit-table-wrap {
  overflow-x: auto;
}

.audit-table {
  min-width: 46em;
}

.audit-table th {
  font-size: 0.75em;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  white-space: nowrap;
}

.audit-row {
  cursor: pointer;
  transition: background-color 0.1s ease;
}

.audit-row:hover {
  background: var(--hover);
}

.audit-expand-col {
  width: 2.5em;
  padding-left: 0.5em !important;
  color: var(--textPrimary);
}

.audit-expand-col i {
  font-size: 1.1em;
  vertical-align: middle;
}

.audit-path-text {
  display: inline-block;
  max-width: 22em;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: bottom;
}

.audit-ip {
  font-family: var(--font-mono, monospace);
  font-size: 0.8em;
  white-space: nowrap;
}

.audit-badge {
  display: inline-block;
  padding: 0.15em 0.5em;
  border-radius: 1em;
  background: var(--divider);
  color: var(--textSecondary);
  font-size: 0.75em;
  font-weight: 500;
  white-space: nowrap;
}

.audit-action-upload,
.audit-action-mkdir,
.audit-action-copy {
  background: rgba(33, 150, 243, 0.15);
  color: var(--blue);
}

.audit-action-download {
  background: rgba(46, 204, 113, 0.15);
  color: var(--icon-green);
}

.audit-action-delete {
  background: rgba(244, 67, 54, 0.15);
  color: var(--red);
}

.audit-action-login,
.audit-action-logout {
  background: var(--surfaceSecondary);
  color: var(--textSecondary);
}

.audit-status {
  font-size: 0.75em;
  font-weight: 500;
  white-space: nowrap;
}

.audit-status--ok {
  color: var(--icon-green);
}

.audit-status--fail {
  color: var(--red);
}

.audit-detail td {
  padding: 0 1em 1em;
  background: var(--surfaceSecondary);
}

.audit-detail-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(14em, 1fr));
  gap: 0.75em 1.5em;
  margin: 0;
  padding: 0.75em 0 0;
}

.audit-detail-grid dt {
  color: var(--textPrimary);
  font-size: 0.7em;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.audit-detail-grid dd {
  margin: 0.15em 0 0;
  overflow-wrap: anywhere;
  word-break: break-word;
  font-size: 0.85em;
}

.audit-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 0.75em;
  padding: 3em 1em;
  color: var(--textPrimary);
}

.audit-state i {
  font-size: 2.5em;
}

.audit-state .spinner {
  display: flex;
}

.audit-state .spinner > div {
  width: 0.8em;
  height: 0.8em;
  margin: 0 0.1em;
  background: var(--iconPrimary);
  border-radius: 100%;
  display: inline-block;
  animation: sk-bouncedelay 1.4s infinite ease-in-out both;
}

.audit-state .spinner .bounce1 {
  animation-delay: -0.32s;
}

.audit-state .spinner .bounce2 {
  animation-delay: -0.16s;
}

.audit-pagination {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 1em;
  flex-wrap: wrap;
  padding: 0 1em 1em;
}

.audit-page-controls {
  display: flex;
  align-items: center;
  gap: 0.5em;
  flex-wrap: wrap;
}

.audit-page-controls .button {
  display: inline-flex;
  align-items: center;
  gap: 0.15em;
  margin: 0;
}

.audit-page-controls .button i {
  font-size: 1.2em;
}

.audit-page-label {
  color: var(--textPrimary);
  font-size: 0.8em;
  white-space: nowrap;
}

@media (max-width: 1100px) {
  .audit-filters {
    grid-template-columns: repeat(3, minmax(8em, 1fr));
  }

  .audit-field--search {
    grid-column: span 3;
  }
}

@media (max-width: 768px) {
  .audit-filters {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .audit-field--search {
    grid-column: span 2;
  }

  .audit-table-wrap {
    overflow: visible;
    margin: 0 0.75em;
  }

  .audit-table {
    min-width: 0;
    margin: 0;
    width: 100%;
  }

  .audit-table thead {
    display: none;
  }

  .audit-table,
  .audit-table tbody,
  .audit-table tr,
  .audit-table td {
    display: block;
    width: 100%;
  }

  .audit-table tr.audit-row {
    border: 1px solid var(--borderPrimary);
    border-radius: 0.35em;
    margin-bottom: 0.6em;
    padding: 0.5em 0.75em;
  }

  .audit-table tr.audit-row:hover {
    background: transparent;
  }

  .audit-table td {
    display: flex;
    justify-content: space-between;
    gap: 1em;
    padding: 0.3em 0;
    text-align: right;
  }

  .audit-table td::before {
    content: attr(data-label);
    color: var(--textPrimary);
    font-weight: 500;
    font-size: 0.8em;
    text-align: left;
  }

  .audit-table td.audit-expand-col {
    display: none;
  }

  .audit-table td.audit-path {
    display: block;
    text-align: left;
  }

  .audit-table td.audit-path::before {
    display: block;
    margin-bottom: 0.15em;
  }

  .audit-path-text {
    max-width: 100%;
    white-space: normal;
    overflow-wrap: anywhere;
  }

  .audit-table tr.audit-detail {
    margin: -0.6em 0 0.6em;
  }

  .audit-table tr.audit-detail td {
    display: block;
    border-radius: 0 0 0.35em 0.35em;
    text-align: left;
  }

  .audit-pagination {
    justify-content: center;
  }

  .audit-page-controls {
    justify-content: center;
  }
}
</style>
