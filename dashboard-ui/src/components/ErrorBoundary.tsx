import { Component, ReactNode } from "react";

/** One page that breaks says so, and the menu around it goes on working. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error?: Error }> {
  state: { error?: Error } = {};

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="card p-5 flex flex-col items-center gap-2 py-10 text-center">
        <p className="text-[14px]">This page broke while it was drawn</p>
        <p className="text-[13px] text-muted max-w-md break-words">{this.state.error.message}</p>
        <button className="text-[13px] text-link hover:underline py-3" onClick={() => this.setState({ error: undefined })}>
          Try again
        </button>
      </div>
    );
  }
}
