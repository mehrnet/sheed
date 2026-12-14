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
const subscription = window.location.pathname.match(/^\/sub\/(.+)\/?$/);
if (subscription) {
  render(
    () => (
      <SubscriptionPage
        token={subscription[1].split("/").map(decodeURIComponent).join("/")}
      />
    ),
    root,
  );
} else {
  render(() => <App />, root);
}
