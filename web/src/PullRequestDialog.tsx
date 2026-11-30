/**
 * "github --pull-request": what the runner would push from this clone, for
 * review, then the push itself. The list comes from the runner (the working
 * copy against GitHub, whatever session made the change), every file can be
 * left out, and each one goes back with the id of the content that was shown,
 * so the runner refuses a file that changed in between. Only reachable while
 * "Allow pull requests" is on. See shared/github.d.ts.
 */
import { useEffect, useMemo, useState } from "react";
import { Dialog } from "./Dialog";
import { patchLines } from "./diff";
import { githubPrOpen, githubPrPreview, suggestBranch, type PullRequestFile, type PullRequestPreview, type PullRequestResult } from "./github";

export function PullRequestDialog({ directory, onClose }: { directory: string; onClose: () => void }) {
  const [preview, setPreview] = useState<PullRequestPreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [left, setLeft] = useState<Set<string>>(new Set());
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [branch, setBranch] = useState<string | null>(null);
  const [draft, setDraft] = useState(true);
  const [sending, setSending] = useState(false);
  const [result, setResult] = useState<PullRequestResult | null>(null);
  const [opened] = useState(() => new Date());

  function load() {
    setLoading(true); setError(null);
    githubPrPreview(directory)
      .then((p) => { setPreview(p); setLeft((old) => new Set([...old].filter((f) => p.files.some((x) => x.file === f)))); })
      .catch((e) => setError((e as Error).message))
      .finally(() => setLoading(false));
  }
  useEffect(load, [directory]);

  // The branch follows the title until it is typed over.
  const branchName = branch ?? suggestBranch(title, opened);
  const included = useMemo(() => (preview?.files ?? []).filter((f) => !left.has(f.file)), [preview, left]);
  const ready = Boolean(title.trim() && branchName.trim() && included.length && !sending && !loading);

  function toggle(file: string, on: boolean) {
    setLeft((old) => {
      const next = new Set(old);
      if (on) next.delete(file); else next.add(file);
      return next;
    });
  }

  async function send() {
    if (!preview || !ready) return;
    setSending(true); setError(null);
    try {
      setResult(await githubPrOpen({
        directory, branch: branchName.trim(), base: preview.base, title: title.trim(), body, draft,
        files: included.map((f) => ({ file: f.file, blob: f.blob })),
      }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSending(false);
    }
  }

  if (result) {
    return (
      <Dialog title="github --pull-request" onClose={onClose}>
        {result.url ? (
          <p>Pull request <b>#{result.number}</b> is open on {result.repo}, from <span className="mono">{result.branch}</span> into <span className="mono">{result.base}</span>.</p>
        ) : (
          <div className="hint danger">{result.warning}</div>
        )}
        <div className="perm-actions center">
          <a className="btn primary wide" href={result.url ?? result.compareUrl} target="_blank" rel="noreferrer">
            {result.url ? "Open the pull request on GitHub ↗" : "Open the pull request by hand on GitHub ↗"}
          </a>
        </div>
        <div className="hint" style={{ textAlign: "center" }}>
          Commit <span className="mono">{result.commit.slice(0, 7)}</span>. The working copy in the workspace was not changed.
        </div>
      </Dialog>
    );
  }

  return (
    <Dialog title="github --pull-request" onClose={sending ? undefined : onClose}>
      {loading && !preview && <div className="hint">comparing the working copy with GitHub…</div>}
      {preview && preview.files.length === 0 && <p>Nothing to send: the working copy of {preview.repo} matches GitHub.</p>}
      {preview && preview.files.length > 0 && (
        <>
          <p>
            These files differ from <span className="mono">{preview.repo}</span> at <span className="mono">{preview.baseCommit.slice(0, 7)}</span>.
            The ones you leave ticked are pushed as one commit on a new branch, and a pull request into <span className="mono">{preview.base}</span> is
            opened under your GitHub account. Untick anything that should not leave this machine, such as scan output.
          </p>
          <div className="pr-files">
            {preview.files.map((f) => <PrFile key={f.file} f={f} on={!left.has(f.file)} onToggle={(on) => toggle(f.file, on)} disabled={sending} />)}
          </div>
          <div className="hint">
            {included.length} of {preview.files.length} file{preview.files.length === 1 ? "" : "s"} will be sent
            {" · "}<button className="link-btn" onClick={load} disabled={loading || sending}>{loading ? "comparing…" : "compare again"}</button>
          </div>

          <div className="field">
            <label htmlFor="pr-title">Title</label>
            <input id="pr-title" type="text" value={title} maxLength={256} onChange={(e) => setTitle(e.target.value)} placeholder="What the change does" autoFocus disabled={sending} />
          </div>
          <div className="field">
            <label htmlFor="pr-body">Description</label>
            <textarea id="pr-body" rows={4} value={body} onChange={(e) => setBody(e.target.value)} placeholder="Why, and what was and was not checked" disabled={sending} />
          </div>
          <div className="field">
            <label htmlFor="pr-branch">New branch</label>
            <input id="pr-branch" type="text" className="mono" value={branchName} onChange={(e) => setBranch(e.target.value)} spellCheck={false} disabled={sending} />
            <div className="hint">It must not exist on GitHub yet. The runner never pushes to an existing branch.</div>
          </div>
          <label className="check"><input type="checkbox" checked={draft} onChange={(e) => setDraft(e.target.checked)} disabled={sending} /> Open as a draft</label>
        </>
      )}
      {error && <div className="hint danger">{error}</div>}
      {preview && preview.files.length > 0 && (
        <div className="perm-actions center">
          <button className="btn primary wide" disabled={!ready} onClick={send}>{sending ? "pushing…" : "Push branch & open pull request"}</button>
        </div>
      )}
    </Dialog>
  );
}

function PrFile({ f, on, onToggle, disabled }: { f: PullRequestFile; on: boolean; onToggle: (on: boolean) => void; disabled: boolean }) {
  const [open, setOpen] = useState(false);
  const lines = useMemo(() => (open && f.patch ? patchLines(f.patch) : []), [open, f.patch]);
  return (
    <div className={"file-diff" + (on ? "" : " left-out")}>
      <div className="file-diff-head pr-file-head">
        <input type="checkbox" checked={on} disabled={disabled} onChange={(e) => onToggle(e.target.checked)} aria-label={`Include ${f.file}`} />
        <button className="pr-file-name" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
          <span className={"chev" + (open ? " open" : "")}>›</span>
          <span className="mono">{f.file}</span>
        </button>
        <span className="muted turn">{f.status === "added" ? "new file" : f.status}</span>
        {f.additions === null ? <span className="muted turn">binary</span> : (
          <>
            <span className="adds">+{f.additions}</span>
            <span className="dels">−{f.deletions ?? 0}</span>
          </>
        )}
      </div>
      {open && (f.patch ? (
        <pre className="diff-lines">
          {lines.map((l, i) =>
            l === null ? <div key={i} className="dl gap">⋯</div>
            : <div key={i} className={"dl " + l.kind}>{l.kind === "add" ? "+ " : l.kind === "del" ? "- " : "  "}{l.text}</div>,
          )}
        </pre>
      ) : (
        <div className="hint pr-no-patch">{f.additions === null ? "A binary file: there is no text to show." : "Too large to show here. Open the file to read it before you include it."}</div>
      ))}
    </div>
  );
}
