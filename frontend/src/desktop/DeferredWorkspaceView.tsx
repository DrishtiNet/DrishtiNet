/**
 * [INPUT]: Receives the label and content of an on-demand desktop view.
 * [OUTPUT]: Shows local load progress and isolates a failed view from desktop navigation.
 * [POS]: Owns presentation while an embedded renderer module loads or fails.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { Component, Suspense, type ReactNode } from "react";
import { ErrorState, LoadingBlock } from "../components/primitives";

export class DeferredWorkspaceView extends Component<{ label: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    const { label, children } = this.props;
    if (this.state.failed) {
      return <div role="alert">
        <ErrorState message={`Could not open ${label}. Reopen DrishtiNet to reload its bundled views.`} />
      </div>;
    }
    return <Suspense fallback={<div role="status"><LoadingBlock label={`Opening ${label}…`} /></div>}>
      {children}
    </Suspense>;
  }
}
