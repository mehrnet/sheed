import { Show, type JSX } from "solid-js";
import { InfoHint, type HintDetails } from "./InfoHint";

export function PageHeader(props: {
  title: string;
  info?: string;
  details?: HintDetails;
  children?: JSX.Element;
}) {
  return (
    <section class="page-head">
      <div class="page-title">
        <h1>{props.title}</h1>
        <Show when={props.info}>
          {(info) => (
            <InfoHint
              title={props.title}
              info={info()}
              details={props.details}
              class="page-info-button"
            />
          )}
        </Show>
      </div>
      <Show when={props.children}>
        <div class="page-actions">{props.children}</div>
      </Show>
    </section>
  );
}
