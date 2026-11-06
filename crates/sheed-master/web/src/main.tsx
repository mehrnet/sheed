import { render } from "solid-js/web";
import App from "./App";
import { applyAppearance } from "./i18n";
import "./styles.css";

applyAppearance();

const root = document.getElementById("root");
if (!root) throw new Error("missing #root");
render(() => <App />, root);
