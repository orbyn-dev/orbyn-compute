import { useEffect, useRef, useState } from "react";
import { bridge, type ComputeBridge } from "../lib/bridge";
import { shortId } from "../lib/format";
import type { RegisteredNode, ShellSessionInfo } from "../lib/types";
import { Icon } from "./Icon";

export function TerminalDrawer({
  node,
  bridgeApi = bridge,
  onClose,
}: {
  node: RegisteredNode;
  bridgeApi?: ComputeBridge;
  onClose: () => void;
}) {
  const [session, setSession] = useState<ShellSessionInfo | null>(null);
  const [connecting, setConnecting] = useState(true);
  const [closedMessage, setClosedMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [output, setOutput] = useState<string>("");
  const [command, setCommand] = useState("");
  const [sending, setSending] = useState(false);

  const historyRef = useRef<string[]>([]);
  const historyIdxRef = useRef<number>(-1);
  const sessionIdRef = useRef<string | null>(null);
  const outputRef = useRef<HTMLPreElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const closingRef = useRef(false);

  useEffect(() => {
    let active = true;
    let unlistenOutput: (() => void) | undefined;
    let unlistenClosed: (() => void) | undefined;

    const setup = async () => {
      try {
        unlistenOutput = await bridgeApi.onShellOutput((ev) => {
          if (!active || ev.session_id !== sessionIdRef.current) return;
          setOutput((prev) => prev + ev.data);
        });
        unlistenClosed = await bridgeApi.onShellClosed((ev) => {
          if (!active || ev.session_id !== sessionIdRef.current) return;
          const detail =
            ev.reason ??
            (ev.exit_code !== undefined && ev.exit_code !== null
              ? `Exited with code ${ev.exit_code}`
              : "Session closed.");
          setClosedMessage(detail);
          sessionIdRef.current = null;
        });

        const opened = await bridgeApi.openShellSession(node.device_id);
        if (!active) {
          void bridgeApi.closeShellSession(opened.session_id).catch(() => undefined);
          return;
        }
        sessionIdRef.current = opened.session_id;
        setSession(opened);
        setConnecting(false);
        setTimeout(() => inputRef.current?.focus(), 0);
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : String(err));
        setConnecting(false);
      }
    };

    void setup();

    return () => {
      active = false;
      unlistenOutput?.();
      unlistenClosed?.();
      const sid = sessionIdRef.current;
      sessionIdRef.current = null;
      if (sid) {
        void bridgeApi.closeShellSession(sid).catch(() => undefined);
      }
    };
  }, [bridgeApi, node.device_id]);

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [output]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        if (!closingRef.current) {
          closingRef.current = true;
          const sid = sessionIdRef.current;
          sessionIdRef.current = null;
          if (sid) {
            void bridgeApi.closeShellSession(sid).catch(() => undefined);
          }
          onClose();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [bridgeApi, onClose]);

  const handleDisconnect = async () => {
    if (closingRef.current) return;
    closingRef.current = true;
    const sid = sessionIdRef.current;
    sessionIdRef.current = null;
    if (sid) {
      await bridgeApi.closeShellSession(sid).catch(() => undefined);
    }
    onClose();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const sid = sessionIdRef.current;
    if (!sid || closedMessage || sending) return;
    const trimmed = command.trim();
    if (!trimmed) return;

    historyRef.current = [trimmed, ...historyRef.current.slice(0, 49)];
    historyIdxRef.current = -1;
    setCommand("");
    setOutput((prev) => `${prev}$ ${trimmed}\n`);
    setSending(true);
    setError(null);
    try {
      await bridgeApi.sendShellInput(sid, `${trimmed}\n`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    const history = historyRef.current;
    if (e.key === "ArrowUp" && history.length > 0) {
      e.preventDefault();
      const nextIdx = Math.min(history.length - 1, historyIdxRef.current + 1);
      historyIdxRef.current = nextIdx;
      setCommand(history[nextIdx] ?? "");
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (historyIdxRef.current <= 0) {
        historyIdxRef.current = -1;
        setCommand("");
      } else {
        const nextIdx = historyIdxRef.current - 1;
        historyIdxRef.current = nextIdx;
        setCommand(history[nextIdx] ?? "");
      }
    }
  };

  const displayName = node.name.trim() || shortId(node.device_id, 14);
  const sandboxLabel = session?.sandbox === "process" ? "Process" : "Container";

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          void handleDisconnect();
        }
      }}
    >
      <div
        className="modal-card term-modal"
        role="dialog"
        aria-modal="true"
        aria-label={`Remote shell — ${displayName}`}
      >
        <div className="modal-head">
          <div>
            <h2>Remote Shell · {displayName}</h2>
            <p className="t3 mono">{node.device_id}</p>
          </div>
          <div className="term-badges">
            <span className="pillx green">X25519 + XChaCha20</span>
            {session && (
              <span className={`pillx ${session.sandbox === "process" ? "amber" : ""}`}>
                {sandboxLabel}
              </span>
            )}
          </div>
        </div>

        {error && (
          <div className="ask error" role="alert">
            <span className="lab">
              <Icon name="alert" small />
              Error
            </span>
            <span className="msg">{error}</span>
          </div>
        )}

        <pre
          ref={outputRef}
          className="term-output mono"
          aria-label="Terminal output"
        >
          {output ||
            (connecting
              ? "Establishing E2E-encrypted X25519 shell session…"
              : "Connected. Type a command and press Enter (↑/↓ for history).")}
        </pre>

        {closedMessage && (
          <div className="ask" role="status">
            <span className="lab">Closed</span>
            <span className="msg">{closedMessage}</span>
          </div>
        )}

        <form className="term-input-row" onSubmit={(e) => void handleSubmit(e)}>
          <span className="term-prompt mono">$</span>
          <input
            ref={inputRef}
            aria-label="Shell command"
            className="field mono term-input"
            type="text"
            placeholder={
              connecting
                ? "Connecting…"
                : closedMessage
                  ? "Session disconnected"
                  : "Enter shell command…"
            }
            disabled={connecting || Boolean(closedMessage) || Boolean(error)}
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            onKeyDown={handleInputKeyDown}
          />
          <button
            type="submit"
            className="btn"
            disabled={connecting || Boolean(closedMessage) || Boolean(error) || sending}
          >
            Send
          </button>
          <button
            type="button"
            className="ghost"
            onClick={() => setOutput("")}
            disabled={!output}
          >
            Clear
          </button>
          <button
            type="button"
            className="ghost"
            onClick={() => void handleDisconnect()}
          >
            {closedMessage || error ? "Close" : "Disconnect"}
          </button>
        </form>
      </div>
    </div>
  );
}
