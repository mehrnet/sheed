import { Icon } from "../components/Icon";

export function NoOwner() {
  return (
    <div class="auth-wrap">
      <div class="auth-card">
        <div class="brand large">
          <span class="brand-mark"><Icon name="shield" size={24} /></span>
          <span class="brand-name">sheed</span>
        </div>
        <h1>No owner yet</h1>
        <p class="muted">For security, owner creation is CLI-only. Run this on the panel host:</p>
        <pre class="auth-command">sheed -C &lt;instance&gt; setup --username root</pre>
        <p class="muted small">The API never accepts an owner-creation request over HTTP.</p>
        <button class="primary" onClick={() => window.location.reload()}>
          <Icon name="refresh" size={16} /> Refresh
        </button>
      </div>
    </div>
  );
}
