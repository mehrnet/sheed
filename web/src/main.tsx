import { render } from "solid-js/web";
import App from "./App";
import { SubscriptionPage } from "./pages/Subscription";
import { applyAppearance } from "./i18n";
import "./styles.css";

applyAppearance();

const root = document.getElementById("root");
if (!root) throw new Error("missing #root");

// The public subscription page is served by the same panel bundle but must
// not boot the admin shell or require a panel login.
function decodePathToken(value: string): string {
  return value
    .split("/")
    .map((part) => {
      try {
        return decodeURIComponent(part);
      } catch {
        return part;
      }
    })
    .join("/");
}

const subscription = window.location.pathname.match(/^\/sub\/(.+)\/?$/);
if (subscription) {
  render(
    () => <SubscriptionPage token={decodePathToken(subscription[1])} />,
    root,
  );
} else {
  render(() => <App />, root);
}
