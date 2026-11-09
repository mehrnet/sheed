import { Show, type JSX } from "solid-js";
import { InfoHint } from "./InfoHint";

export function PageHeader(props: {
  title: string;
  info?: string;
  children?: JSX.Element;
}) {
  return (
    <section class="page-head">
      <div class="page-title">
        <h1>{props.title}</h1>
        <Show when={props.info}>
          {(info) => (
            <InfoHint title={props.title} info={info()} class="page-info-button" />
          )}
        </Show>
      </div>
      <Show when={props.children}>
        <div class="page-actions">{props.children}</div>
      </Show>
    </section>
  );
}
