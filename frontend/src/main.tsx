import React, { ChangeEvent, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { Activity, AlertTriangle, Database, Download, FileSpreadsheet, FileText, Moon, RadioTower, Search, ShieldCheck, Sun, Trash2, Upload } from "lucide-react";
import "./styles.css";

const API = "http://127.0.0.1:8000";
const INGEST_API = "http://127.0.0.1:8001";
const IMPORT_BATCH_SIZE = 1000;

type Alert = {
  alert_id: string;
  title: string;
  severity: string;
  risk_score: number;
  status: string;
  entities?: Record<string, string | null>;
  "@timestamp": string;
};

type EventDoc = {
  "@timestamp": string;
  event: { category: string; action: string; outcome: string; risk_score: number };
  source?: { ip?: string };
  destination?: { ip?: string };
  user?: { name?: string };
  message: string;
};

type Dataset = {
  source_type: string;
  source_name: string;
  records: Array<Record<string, unknown> | string>;
};

type Status = {
  message: string;
  tone: "info" | "success" | "error";
  loading?: boolean;
};

const views = ["Overview", "Alerts", "Event Search", "Rules", "Reports"];
const nslKddColumns = [
  "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
  "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
  "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login",
  "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
  "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
  "dst_host_diff_srv_rate", "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
  "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty"
];

const demoDatasets: Dataset[] = [
  {
    source_type: "auth",
    source_name: "linux-auth",
    records: [
      { "timestamp": "2026-07-18T10:00:00Z", "source_ip": "45.12.8.1", "destination_ip": "10.0.0.5", "username": "admin", "event_type": "ssh_login", "status": "failure", "hostname": "auth-server-01", "message": "Failed SSH login for admin" },
      { "timestamp": "2026-07-18T10:00:30Z", "source_ip": "45.12.8.1", "destination_ip": "10.0.0.5", "username": "admin", "event_type": "ssh_login", "status": "failure", "hostname": "auth-server-01", "message": "Failed SSH login for admin" },
      { "timestamp": "2026-07-18T10:01:00Z", "source_ip": "45.12.8.1", "destination_ip": "10.0.0.5", "username": "admin", "event_type": "ssh_login", "status": "failure", "hostname": "auth-server-01", "message": "Failed SSH login for admin" },
      { "timestamp": "2026-07-18T10:01:30Z", "source_ip": "45.12.8.1", "destination_ip": "10.0.0.5", "username": "admin", "event_type": "ssh_login", "status": "failure", "hostname": "auth-server-01", "message": "Failed SSH login for admin" },
      { "timestamp": "2026-07-18T10:02:00Z", "source_ip": "45.12.8.1", "destination_ip": "10.0.0.5", "username": "admin", "event_type": "ssh_login", "status": "failure", "hostname": "auth-server-01", "message": "Failed SSH login for admin" }
    ]
  },
  {
    source_type: "firewall",
    source_name: "edge-fw-01",
    records: [
      { "timestamp": "2026-07-18T10:04:00Z", "source_ip": "45.12.8.1", "destination_ip": "10.0.0.10", "destination_port": 443, "protocol": "tcp", "action": "blocked", "hostname": "edge-fw-01", "message": "Inbound connection blocked" }
    ]
  },
  {
    source_type: "suricata",
    source_name: "suricata-eve",
    records: [
      { "timestamp": "2026-07-18T10:06:00Z", "src_ip": "10.0.0.5", "dest_ip": "203.0.113.40", "src_port": 51512, "dest_port": 443, "proto": "TCP", "alert": { "signature": "ET MALWARE Possible C2 Beacon", "severity": 1 }, "host": "auth-server-01", "message": "Suricata critical malware alert" }
    ]
  }
];

function App() {
  const [view, setView] = useState("Overview");
  const [summary, setSummary] = useState({ events: 0, alerts: 0, critical_alerts: 0 });
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [events, setEvents] = useState<EventDoc[]>([]);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<Status | null>(null);
  const [modal, setModal] = useState<"demo" | "upload" | null>(null);
  const [pendingDataset, setPendingDataset] = useState<Dataset | null>(null);
  const [sourceType, setSourceType] = useState("firewall");
  const [sourceName, setSourceName] = useState("uploaded-source");
  const [url, setUrl] = useState("");
  const [fileInputKey, setFileInputKey] = useState(0);

  const [themeMode, setThemeMode] = useState<"light" | "dark" | "system">(() => {
    return (localStorage.getItem("theme-mode") as "light" | "dark" | "system") || "system";
  });
  const [activeTheme, setActiveTheme] = useState<"light" | "dark">("dark");

  useEffect(() => {
    localStorage.setItem("theme-mode", themeMode);
    if (themeMode === "system") {
      const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
      const handleChange = (e: MediaQueryListEvent | MediaQueryList) => {
        setActiveTheme(e.matches ? "dark" : "light");
      };
      handleChange(mediaQuery);
      mediaQuery.addEventListener("change", handleChange);
      return () => mediaQuery.removeEventListener("change", handleChange);
    } else {
      setActiveTheme(themeMode);
    }
  }, [themeMode]);

  async function refresh() {
    const eventQuery = query ? `?q=${encodeURIComponent(query)}` : "";
    const [summaryResponse, alertResponse, eventResponse] = await Promise.all([
      fetch(`${API}/api/dashboard/summary`),
      fetch(`${API}/api/alerts`),
      fetch(`${API}/api/events/search${eventQuery}`),
    ]);
    setSummary(await summaryResponse.json());
    setAlerts((await alertResponse.json()).alerts ?? []);
    setEvents((await eventResponse.json()).events ?? []);
  }

  async function importDatasets(datasets: Dataset[]) {
    const totalRecords = datasets.reduce((sum, d) => sum + d.records.length, 0);
    let sentRecords = 0;

    setStatus({ message: "Initializing import pipeline (0%)", tone: "info", loading: true });

    for (const dataset of datasets) {
      for (let start = 0; start < dataset.records.length; start += IMPORT_BATCH_SIZE) {
        const batch = dataset.records.slice(start, start + IMPORT_BATCH_SIZE);
        const response = await fetch(`${INGEST_API}/api/ingest/bulk`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...dataset, records: batch }),
        });
        if (!response.ok) {
          setStatus({ message: "Import failed. Check ingestion-service logs.", tone: "error" });
          return;
        }
        sentRecords += batch.length;
        const percent = Math.round((sentRecords / totalRecords) * 70);
        setStatus({
          message: `Streaming logs: ${percent}% (${sentRecords.toLocaleString()} / ${totalRecords.toLocaleString()} records)`,
          tone: "info",
          loading: true,
        });
      }
    }
    setModal(null);

    let progress = 70;
    const interval = setInterval(() => {
      progress += 5;
      if (progress >= 100) {
        clearInterval(interval);
        setStatus({ message: "Logs fully indexed. Dashboard updated! (100%)", tone: "success" });
        refresh().catch(console.error);
        setTimeout(() => setStatus(null), 3000);
      } else {
        setStatus({
          message: `Normalizing and indexing events: ${progress}%`,
          tone: "info",
          loading: true
        });
      }
    }, 600);
  }

  async function clearResults() {
    setStatus({ message: "Clearing indexed events and alerts", tone: "info", loading: true });
    const response = await fetch(`${API}/api/admin/clear`, { method: "DELETE" });
    if (!response.ok) {
      setStatus({ message: "Clear failed. Check backend-api logs.", tone: "error" });
      return;
    }
    setAlerts([]);
    setEvents([]);
    setSummary({ events: 0, alerts: 0, critical_alerts: 0 });
    resetUploadForm();
    setStatus({ message: "Cleared indexed events, alerts, and pending upload preview.", tone: "success" });
  }

  function resetUploadForm() {
    setPendingDataset(null);
    setSourceType("firewall");
    setSourceName("uploaded-source");
    setUrl("");
    setFileInputKey((key) => key + 1);
  }

  async function handleFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setSourceName(file.name);
    const detectedType = file.name.toLowerCase().includes("nsl-kdd") ? "app" : sourceType;
    setSourceType(detectedType);
    setPendingDataset(parseDataset(text, file.name, detectedType, file.name));
  }

  async function loadUrl() {
    if (!url) return;
    setStatus({ message: "Fetching remote log for preview", tone: "info", loading: true });
    let processedUrl = url.trim();
    if (processedUrl.includes("github.com") && processedUrl.includes("/blob/")) {
      processedUrl = processedUrl
        .replace("github.com", "raw.githubusercontent.com")
        .replace("/blob/", "/");
    }
    try {
      const response = await fetch(`${INGEST_API}/api/preview/url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: processedUrl }),
      });
      if (!response.ok) {
        throw new Error(`Failed to fetch URL. Status code: ${response.status}`);
      }
      const payload = await response.json();
      const text = payload.text || "";
      const trimmed = text.trim();
      if (trimmed.startsWith("<!DOCTYPE") || trimmed.startsWith("<html") || trimmed.startsWith("<HTML")) {
        throw new Error("The URL resolved to an HTML web page instead of raw log data. Please make sure to provide a direct link to the raw log, CSV, or JSON file.");
      }
      const name = processedUrl.split("/").pop() || "remote-log";
      setSourceName(name);
      setPendingDataset(parseDataset(text, name, sourceType, name));
      setStatus({ message: "Remote log loaded for preview.", tone: "success" });
    } catch (err: any) {
      setStatus({
        message: err.message || "Could not fetch URL. Please verify the URL or try downloading the file.",
        tone: "error"
      });
    }
  }

  useEffect(() => {
    refresh().catch(console.error);
    const socket = new WebSocket("ws://127.0.0.1:8000/ws/alerts");
    socket.onmessage = (message) => {
      const alert = JSON.parse(message.data);
      setAlerts((current) => [alert, ...current].slice(0, 100));
      setSummary((current) => ({
        ...current,
        alerts: current.alerts + 1,
        critical_alerts: alert.severity === "critical" ? current.critical_alerts + 1 : current.critical_alerts,
      }));
    };
    return () => socket.close();
  }, []);

  const cycleTheme = () => {
    setThemeMode((current) => (activeTheme === "light" ? "dark" : "light"));
  };

  return (
    <main className="shell" data-theme={activeTheme}>
      <aside className="sidebar">
        <div className="brand"><ShieldCheck size={24} /> Sentinel SIEM</div>
        <nav>
          {views.map((item) => {
            const descriptions: Record<string, string> = {
              "Overview": "Unified operational view of events, alerts, and system health.",
              "Alerts": "Investigate and triage high-risk alerts generated by detection engines.",
              "Event Search": "Query and analyze normalized event logs using structured filters.",
              "Rules": "Manage active detection patterns and correlation logic.",
              "Reports": "Export comprehensive investigation packages and reports."
            };
            return (
              <div className="nav-item-wrapper" key={item} data-tooltip={descriptions[item]}>
                <button className={view === item ? "active" : ""} onClick={() => setView(item)}>{item}</button>
              </div>
            );
          })}
        </nav>
      </aside>

      <section className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">Enterprise Log Analysis</p>
            <h1>SOC Investigation Dashboard</h1>
          </div>
          <div className="actions">
            <button onClick={() => setModal("demo")}><Database size={16} /> Load Demo Data</button>
            <button onClick={() => { resetUploadForm(); setModal("upload"); }}><Upload size={16} /> Upload Logs</button>
            <button className="dangerButton" onClick={clearResults}><Trash2 size={16} /> Clear</button>
            <button className="ghost" onClick={cycleTheme}>
              {activeTheme === "dark" ? <Sun size={16} /> : <Moon size={16} />} {activeTheme === "dark" ? "Dark" : "Light"}
            </button>
          </div>
        </header>

        {status && <StatusToast status={status} />}

        <section className="metrics">
          <Metric label="Events Indexed" value={summary.events} />
          <Metric label="Open Alerts" value={summary.alerts} />
          <Metric label="Critical Alerts" value={summary.critical_alerts} danger />
        </section>

        {view === "Overview" && (
          <section className="grid">
            <AlertsPanel alerts={alerts} compact />
            <EventsPanel events={events} query={query} setQuery={setQuery} refresh={refresh} />
          </section>
        )}
        {view === "Alerts" && <AlertsPanel alerts={alerts} />}
        {view === "Event Search" && <EventsPanel events={events} query={query} setQuery={setQuery} refresh={refresh} full />}
        {view === "Rules" && <RulesPanel />}
        {view === "Reports" && <ReportsPanel alerts={alerts} events={events} />}
      </section>

      {modal === "demo" && (
        <PreviewModal
          title="Demo Attack Data Preview"
          datasets={demoDatasets}
          onClose={() => setModal(null)}
          onImport={() => importDatasets(demoDatasets)}
        />
      )}

      {modal === "upload" && (
        <UploadModal
          sourceType={sourceType}
          sourceName={sourceName}
          url={url}
          dataset={pendingDataset}
          setSourceType={setSourceType}
          setSourceName={setSourceName}
          setUrl={setUrl}
          onFile={handleFile}
          onLoadUrl={loadUrl}
          onClear={resetUploadForm}
          fileInputKey={fileInputKey}
          onClose={() => setModal(null)}
          onImport={() => pendingDataset && importDatasets([{ ...pendingDataset, source_type: sourceType, source_name: sourceName }])}
        />
      )}
    </main>
  );
}

function PreviewModal({ title, datasets, onClose, onImport }: { title: string; datasets: Dataset[]; onClose: () => void; onImport: () => void }) {
  const total = datasets.reduce((count, dataset) => count + dataset.records.length, 0);
  return (
    <div className="modalBackdrop">
      <section className="modal">
        <div className="modalHead">
          <div><p className="eyebrow">Preview Before Import</p><h2>{title}</h2></div>
          <button className="ghost" onClick={onClose}>Close</button>
        </div>
        <p className="summaryLine">{datasets.length} sources | {total} records</p>
        <DatasetPreview datasets={datasets} />
        <div className="modalActions">
          <button onClick={onImport}>Import</button>
        </div>
      </section>
    </div>
  );
}

function UploadModal(props: {
  sourceType: string;
  sourceName: string;
  url: string;
  dataset: Dataset | null;
  setSourceType: (value: string) => void;
  setSourceName: (value: string) => void;
  setUrl: (value: string) => void;
  onFile: (event: ChangeEvent<HTMLInputElement>) => void;
  onLoadUrl: () => void;
  onClear: () => void;
  fileInputKey: number;
  onClose: () => void;
  onImport: () => void;
}) {
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const options = [
    { value: "auth", label: "auth", desc: "Parses authentication events (e.g. SSH logins) to detect brute force." },
    { value: "firewall", label: "firewall", desc: "Parses network traffic logs to flag blocked or suspicious connections." },
    { value: "suricata", label: "suricata", desc: "Parses Suricata IDS rules to evaluate signature-matched exploits." },
    { value: "app", label: "app", desc: "Parses general application outputs or custom datasets (like NSL-KDD)." }
  ];

  const selectedOption = options.find(opt => opt.value === props.sourceType) || options[1];

  return (
    <div className="modalBackdrop">
      <section className="modal">
        <div className="modalHead">
          <div><p className="eyebrow">Attach Logs</p><h2>Upload / URL Import</h2></div>
          <button className="ghost" onClick={props.onClose}>Close</button>
        </div>
        <div className="formGrid">
          <label className="sourceTypeLabel">
            <div className="labelHelp">
              Source Type
              <span className="infoBadge">Hover for details</span>
              <span className="tooltipText">
                Why select Source Type? It determines how the logs are parsed (extracting user, IP, etc.) to evaluate security risk.
              </span>
            </div>

            <div className="customDropdown">
              <div className="customDropdownSelected" onClick={() => setDropdownOpen(!dropdownOpen)}>
                {selectedOption.label} <span className="dropdownArrow">▼</span>
              </div>
              {dropdownOpen && (
                <div className="customDropdownMenu">
                  {options.map((opt) => (
                    <div
                      key={opt.value}
                      className={`customDropdownItem ${props.sourceType === opt.value ? "selected" : ""}`}
                      onClick={() => {
                        props.setSourceType(opt.value);
                        setDropdownOpen(false);
                      }}
                    >
                      <div className="itemLabel">{opt.label}</div>
                      <div className="itemDesc">{opt.desc}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </label>
          <label>Source Name
            <input value={props.sourceName} onChange={(event) => props.setSourceName(event.target.value)} />
          </label>
          <label>Upload JSON / CSV / LOG
            <input key={props.fileInputKey} type="file" accept=".json,.csv,.log,.txt" className="fileInput" onChange={props.onFile} />
          </label>
          <label>Web Link to .log / .csv / .json
            <div className="inlineInput">
              <input value={props.url} onChange={(event) => props.setUrl(event.target.value)} placeholder="https://example.com/firewall.csv" />
              <button type="button" onClick={props.onLoadUrl}>Load</button>
            </div>
          </label>
        </div>
        {props.dataset ? <DatasetPreview datasets={[{ ...props.dataset, source_type: props.sourceType, source_name: props.sourceName }]} /> : <p className="empty">Attach a file or load a URL to preview structured records before import.</p>}
        {props.dataset && props.dataset.records.length > IMPORT_BATCH_SIZE && <p className="empty">Large dataset detected. Import will stream in {IMPORT_BATCH_SIZE.toLocaleString()}-record batches.</p>}
        <div className="modalActions">
          <button className="ghost" onClick={props.onClear}>Clear Attachment</button>
          <button disabled={!props.dataset} onClick={props.onImport}>Import</button>
        </div>
      </section>
    </div>
  );
}

function DatasetPreview({ datasets }: { datasets: Dataset[] }) {
  return (
    <div className="previewList">
      {datasets.map((dataset) => (
        <article className="previewBlock" key={`${dataset.source_type}-${dataset.source_name}`}>
          <h3>{dataset.source_type} | {dataset.source_name}</h3>
          <p>{dataset.records.length} records</p>
          <div className="tableWrap">
            <table>
              <thead>
                <tr>{previewColumns(dataset.records).map((column) => <th key={column}>{column}</th>)}</tr>
              </thead>
              <tbody>
                {dataset.records.slice(0, 5).map((record, index) => (
                  <tr key={index}>{previewColumns(dataset.records).map((column) => <td key={column}>{cellValue(record, column)}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>
      ))}
    </div>
  );
}

function parseDataset(text: string, filename: string, sourceType: string, sourceName: string): Dataset {
  const trimmed = text.trim();
  if (filename.endsWith(".json") || trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed);
    return { source_type: sourceType, source_name: sourceName, records: Array.isArray(parsed) ? parsed : [parsed] };
  }
  if (filename.endsWith(".csv")) {
    return { source_type: sourceType, source_name: sourceName, records: parseCsv(trimmed) };
  }
  return { source_type: sourceType, source_name: sourceName, records: trimmed.split(/\r?\n/).filter(Boolean) };
}

function parseCsv(text: string): Record<string, string>[] {
  const rows = text.split(/\r?\n/).filter(Boolean).map(parseCsvLine);
  let headers = rows.shift() ?? [];
  if (looksLikeNslKdd(headers)) {
    rows.unshift(headers);
    headers = nslKddColumns;
  }
  return rows.map((row) => Object.fromEntries(headers.map((header, index) => [header || `field_${index + 1}`, row[index] ?? ""])));
}

function parseCsvLine(row: string): string[] {
  const cells: string[] = [];
  let current = "";
  let quoted = false;
  for (let index = 0; index < row.length; index += 1) {
    const char = row[index];
    if (char === "\"") quoted = !quoted;
    else if (char === "," && !quoted) {
      cells.push(current.trim());
      current = "";
    } else current += char;
  }
  cells.push(current.trim());
  return cells;
}

function looksLikeNslKdd(firstRow: string[]) {
  return firstRow.length >= 41 && ["tcp", "udp", "icmp"].includes((firstRow[1] ?? "").toLowerCase());
}

function previewColumns(records: Array<Record<string, unknown> | string>): string[] {
  const firstObject = records.find((record) => typeof record === "object") as Record<string, unknown> | undefined;
  return firstObject ? Object.keys(firstObject).slice(0, 8) : ["raw_log"];
}

function cellValue(record: Record<string, unknown> | string, column: string): string {
  if (typeof record === "string") return record.slice(0, 120);
  const value = record[column];
  return typeof value === "object" ? JSON.stringify(value) : String(value ?? "");
}

function AlertsPanel({ alerts, compact = false }: { alerts: Alert[]; compact?: boolean }) {
  return (
    <div className={`panel ${compact ? "" : "full"}`}>
      <div className="panelHead"><h2>{compact ? "Live Alerts" : "Alert Triage Queue"}</h2><AlertTriangle size={18} /></div>
      <div className="alertList">
        {alerts.map((alert) => (
          <article className="alertItem" key={alert.alert_id}>
            <span className={`severity ${alert.severity}`}>{alert.severity}</span>
            <strong>{alert.title}</strong>
            <p>Risk {alert.risk_score} | Source {alert.entities?.source_ip ?? "-"} | User {alert.entities?.user ?? "-"} | {alert.status}</p>
          </article>
        ))}
        {!alerts.length && <p className="empty">No alerts yet. Click Load Demo Data.</p>}
      </div>
    </div>
  );
}

function EventsPanel({ events, query, setQuery, refresh, full = false }: { events: EventDoc[]; query: string; setQuery: (value: string) => void; refresh: () => Promise<void>; full?: boolean }) {
  return (
    <div className={`panel ${full ? "full" : ""}`}>
      <div className="panelHead"><h2>Event Search</h2><Search size={18} /></div>
      <form className="search" onSubmit={(event) => { event.preventDefault(); refresh(); }}>
        <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="45.12.8.1 OR admin OR ssh_login" />
        <button type="submit">Search</button>
      </form>
      <div className="eventList">
        {events.map((event, index) => (
          <article className="eventItem" key={`${event["@timestamp"]}-${index}`}>
            <strong>{event.event.category} / {event.event.action}</strong>
            <p>{event.source?.ip ?? "-"} {"->"} {event.destination?.ip ?? "-"} | {event.user?.name ?? "no user"} | Risk {event.event.risk_score}</p>
            <small>{event.message}</small>
          </article>
        ))}
        {!events.length && <p className="empty">No events found.</p>}
      </div>
    </div>
  );
}

function RulesPanel() {
  const rules = useMemo(() => [
    ["Possible Brute Force Login", "5 failed authentication events from one source IP within 5 minutes", "High", "T1110"],
    ["Firewall Blocked Suspicious Traffic", "Blocked firewall event from a source or destination under investigation", "Medium", "T1046"],
    ["IDS Critical Alert", "Suricata alert with high confidence or critical severity", "Critical", "T1040, T1059"],
  ], []);
  return (
    <div className="panel full">
      <div className="panelHead"><h2>Detection Rules</h2><RadioTower size={18} /></div>
      {rules.map((rule) => (
        <article className="eventItem" key={rule[0]}>
          <strong>{rule[0]}</strong>
          <p>{rule[1]}</p>
          <small>Severity: {rule[2]} | MITRE: {rule[3]}</small>
        </article>
      ))}
    </div>
  );
}

function ReportsPanel({ alerts, events }: { alerts: Alert[]; events: EventDoc[] }) {
  const report = buildReport(alerts, events);
  return (
    <div className="panel full">
      <div className="panelHead">
        <h2>Incident Report Preview</h2>
        <div className="actions">
          <button onClick={() => downloadFile("sentinel-siem-report.txt", report, "text/plain")}><Download size={16} /> Report</button>
          <button onClick={() => downloadDocx(alerts, events)}><FileText size={16} /> Word DOC</button>
          <button onClick={() => downloadFile("sentinel-siem-results.csv", exportCsv(alerts, events), "text/csv")}><FileSpreadsheet size={16} /> Excel CSV</button>
        </div>
      </div>
      <p className="empty">Use the alert queue and related events as the investigation packet for this build.</p>
      <pre className="report">{report}</pre>
    </div>
  );
}

function StatusToast({ status }: { status: Status }) {
  return (
    <div className={`notice ${status.tone}`}>
      {status.loading && <span className="sonar" />}
      <span>{status.message}</span>
    </div>
  );
}

function buildReport(alerts: Alert[], events: EventDoc[]) {
  const critical = alerts.filter((alert) => alert.severity === "critical").length;
  return [
    "Sentinel SIEM Investigation Report",
    `Generated: ${new Date().toISOString()}`,
    "",
    `Alerts: ${alerts.length}`,
    `Critical Alerts: ${critical}`,
    `Events Reviewed: ${events.length}`,
    "",
    "Top Alerts:",
    ...(alerts.slice(0, 10).map((alert) => `- ${alert.severity.toUpperCase()} | Risk ${alert.risk_score} | ${alert.title} | Source ${alert.entities?.source_ip ?? "-"}`)),
    "",
    "Recommended Actions:",
    "- Validate source IPs and affected identities",
    "- Block malicious infrastructure if confirmed",
    "- Review endpoint and authentication activity",
    "- Export this report into the incident record"
  ].join("\n");
}

function exportCsv(alerts: Alert[], events: EventDoc[]) {
  const getEventSeverityText = (risk: number) => {
    if (risk >= 90) return "critical";
    if (risk >= 70) return "high";
    if (risk >= 40) return "medium";
    return "low";
  };

  const rows = [
    ["type", "severity", "risk_score", "title_or_action", "source_ip", "destination_ip", "user", "timestamp"],
    ...alerts.map((alert) => ["alert", alert.severity, String(alert.risk_score), alert.title, alert.entities?.source_ip ?? "", alert.entities?.destination_ip ?? "", alert.entities?.user ?? "", alert["@timestamp"]]),
    ...events.map((event) => {
      const risk = event.event.risk_score;
      const severity = getEventSeverityText(risk);
      return ["event", severity, String(risk), event.event.action, event.source?.ip ?? "", event.destination?.ip ?? "", event.user?.name ?? "", event["@timestamp"]];
    })
  ];
  return rows.map((row) => row.map((cell) => `"${String(cell).replace(/"/g, "\"\"")}"`).join(",")).join("\n");
}

function downloadDocx(alerts: Alert[], events: EventDoc[]) {
  const getEventSeverityText = (risk: number) => {
    if (risk >= 90) return "critical";
    if (risk >= 70) return "high";
    if (risk >= 40) return "medium";
    return "low";
  };
  const critical = alerts.filter((alert) => alert.severity === "critical").length;
  const dateStr = new Date().toLocaleString();

  const html = `
    <html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word" xmlns="http://www.w3.org/TR/REC-html40">
    <head>
      <title>Sentinel SIEM Investigation Report</title>
      <!--[if gte mso 9]>
      <xml>
        <w:WordDocument>
          <w:View>Print</w:View>
          <w:Zoom>100</w:Zoom>
          <w:DoNotOptimizeForBrowser/>
        </w:WordDocument>
      </xml>
      <![endif]-->
      <style>
        body {
          font-family: 'Segoe UI', Arial, sans-serif;
          color: #1a202c;
          line-height: 1.5;
          margin: 1in;
        }
        h1 {
          color: #0f6b82;
          font-size: 24pt;
          border-bottom: 2px solid #0f6b82;
          padding-bottom: 6px;
        }
        h2 {
          color: #1e293b;
          font-size: 16pt;
          margin-top: 20pt;
        }
        table {
          width: 100%;
          border-collapse: collapse;
          margin-top: 10pt;
        }
        th, td {
          border: 1px solid #cbd5e1;
          padding: 8px;
          font-size: 10pt;
          text-align: left;
        }
        th {
          background-color: #f1f5f9;
          font-weight: bold;
        }
        .meta {
          font-size: 10pt;
          color: #64748b;
          margin-bottom: 20pt;
        }
        .badge {
          padding: 2px 6px;
          border-radius: 4px;
          font-size: 9pt;
          font-weight: bold;
        }
        .critical { background-color: #fee2e2; color: #991b1b; }
        .high { background-color: #fef3c7; color: #92400e; }
        .medium { background-color: #e0f2fe; color: #075985; }
        .low { background-color: #f1f5f9; color: #334155; }
      </style>
    </head>
    <body>
      <h1>Sentinel SIEM Investigation Report</h1>
      <p class="meta">Generated: ${dateStr}</p>
      
      <h2>Executive Summary</h2>
      <table style="width: 50%;">
        <tr><th>Metric</th><th>Count</th></tr>
        <tr><td>Total Alerts</td><td>${alerts.length}</td></tr>
        <tr><td>Critical Alerts</td><td>${critical}</td></tr>
        <tr><td>Events Reviewed</td><td>${events.length}</td></tr>
      </table>

      <h2>Triage Alerts Queue</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>Risk Score</th>
            <th>Source IP</th>
            <th>User</th>
            <th>Timestamp</th>
          </tr>
        </thead>
        <tbody>
          ${alerts.map(alert => `
            <tr>
              <td><span class="badge ${alert.severity}">${alert.severity.toUpperCase()}</span></td>
              <td><b>${alert.title}</b></td>
              <td>${alert.risk_score}</td>
              <td>${alert.entities?.source_ip ?? "-"}</td>
              <td>${alert.entities?.user ?? "-"}</td>
              <td>${alert["@timestamp"]}</td>
            </tr>
          `).join("")}
          ${alerts.length === 0 ? '<tr><td colspan="6" style="text-align:center;">No alerts in triage queue.</td></tr>' : ''}
        </tbody>
      </table>

      <h2>Events Log Breakdown</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Risk Score</th>
            <th>Action</th>
            <th>Source IP</th>
            <th>Destination IP</th>
            <th>User</th>
            <th>Timestamp</th>
          </tr>
        </thead>
        <tbody>
          ${events.map(event => `
            <tr>
              <td><span class="badge ${getEventSeverityText(event.event.risk_score)}">${getEventSeverityText(event.event.risk_score).toUpperCase()}</span></td>
              <td>${event.event.risk_score}</td>
              <td>${event.event.action}</td>
              <td>${event.source?.ip ?? "-"}</td>
              <td>${event.destination?.ip ?? "-"}</td>
              <td>${event.user?.name ?? "-"}</td>
              <td>${event["@timestamp"]}</td>
            </tr>
          `).join("")}
          ${events.length === 0 ? '<tr><td colspan="7" style="text-align:center;">No events.</td></tr>' : ''}
        </tbody>
      </table>

      <h2>Recommended Actions</h2>
      <ul>
        <li>Validate source IPs and affected identities.</li>
        <li>Block malicious infrastructure if confirmed.</li>
        <li>Review endpoint and authentication activity.</li>
        <li>Export this report into the incident record.</li>
      </ul>
    </body>
    </html>
  `;

  const blob = new Blob(['\ufeff' + html], { type: 'application/msword' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "sentinel-siem-report.doc";
  link.click();
  URL.revokeObjectURL(url);
}

function downloadFile(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

function Metric({ label, value, danger = false }: { label: string; value: number; danger?: boolean }) {
  return (
    <div className={`metric ${danger ? "danger" : ""}`}>
      <span>{label}</span>
      <strong>{value.toLocaleString()}</strong>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
