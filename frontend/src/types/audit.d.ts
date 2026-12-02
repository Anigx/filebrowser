interface IAuditEntry {
  id: number;
  time: string;
  action: string;
  username: string;
  userId: number;
  path: string;
  destination?: string;
  size?: number | null;
  ip: string;
  userAgent: string;
  method: string;
  requestPath: string;
  success: boolean;
  shareId?: string;
}

interface IAuditResponse {
  total: number;
  page: number;
  per_page: number;
  entries: IAuditEntry[];
}

interface IAuditParams {
  page: number;
  perPage: number;
  q?: string;
  action?: string;
  user?: string;
  from?: string;
  to?: string;
}

interface IAuditExportParams {
  q?: string;
  action?: string;
  user?: string;
  from?: string;
  to?: string;
}

interface IAuditUnread {
  unread: number;
}
