/**
 * The "Changes" modal: every file the agent edited this session, as a diff.
 * When the project is a GitHub clone and pull requests are allowed (the switch
 * in the GitHub dialog, off by default), it also leads to the pull request dialog.
 */
import { useEffect, useMemo, useState } from "react";
import type { FileDiff } from "./agentApi";
import { lineDiff, patchLines, withContext } from "./diff";
import { cloneFor, githubStatus } from "./github";
import { GitHubIcon } from "./icons";
import { PullRequestDialog } from "./PullRequestDialog";

export function DiffModal({ diff, directory, onClose }: { diff: FileDiff[] | string; directory?: string; onClose: () => void }) {
  const [canSend, setCanSend] = useState(false);
  const [sending, setSending] = useState(false);
  useEffect(() => {
    if (!directory) return;
    let live = true;
    githubStatus()
      .then((s) => { if (live) setCanSend(s.write.enabled && s.connected && !s.sealed && cloneFor(s, directory) !== null); })
      .catch(() => {});
    return () => { live = false; };
  }, [directory]);
  useEffect(() => {
    if (sending) return; // the pull request dialog handles Esc while it is open
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, sending]);
  if (sending && directory) return <PullRequestDialog directory={directory} onClose={() => setSending(false)} />;
  return (
    <div className="overlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <span className="modal-title"><span className="dot r" aria-hidden />git diff --session</span>
          <span className="modal-actions">
            {canSend && (
              <button className="btn sm gh-open" style={{ marginTop: 0 }} onClick={() => setSending(true)} title="Review what would be pushed, then open a pull request">
                <GitHubIcon size={13} /> pull request…
              </button>
            )}
            <button className="icon-btn close-x" onClick={onClose} aria-label="Close" title="Close (Esc)">✕</button>
          </span>
        </div>
        <div className="modal-body">
          {typeof diff === "string" ? <pre className="diff-raw">{diff}</pre>
            : diff.length === 0 ? (
              <p className="muted">
                No changes recorded. OpenCode tracks changes only in git repositories — run <code className="mono">git init</code> in
                the project folder to see them here.
              </p>
            )
            : diff.map((f, i) => <FileDiffView key={`${f.turn ?? 0}-${f.file}-${i}`} f={f} />)}
        </div>
      </div>
    </div>
  );
}

function FileDiffView({ f }: { f: FileDiff }) {
  const [open, setOpen] = useState(true);
  const lines = useMemo(
    () => (f.patch !== undefined ? patchLines(f.patch) : withContext(lineDiff(f.before ?? "", f.after ?? ""))),
    [f.patch, f.before, f.after],
  );
  return (
    <div className="file-diff">
      <button className="file-diff-head" onClick={() => setOpen((v) => !v)}>
        <span className={"chev" + (open ? " open" : "")}>›</span>
        <span className="mono">{f.file}</span>
        {f.turn ? <span className="muted turn">prompt {f.turn}</span> : null}
        <span className="adds">+{f.additions ?? 0}</span>
        <span className="dels">−{f.deletions ?? 0}</span>
      </button>
      {open && (
        <pre className="diff-lines">
          {lines.map((l, i) =>
            l === null ? <div key={i} className="dl gap">⋯</div>
            : <div key={i} className={"dl " + l.kind}>{l.kind === "add" ? "+ " : l.kind === "del" ? "- " : "  "}{l.text}</div>,
          )}
        </pre>
      )}
    </div>
  );
}
