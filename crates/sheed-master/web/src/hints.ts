import { t } from "./i18n";
import type { HintDetails } from "./components/InfoHint";

export function packageHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("packages.doc.whatTitle"),
        body: t("packages.doc.whatBody"),
        items: [
          t("packages.doc.itemQuota"),
          t("packages.doc.itemRoaming"),
          t("packages.doc.itemBurnable"),
          t("packages.doc.itemMultiple"),
        ],
      },
    ],
    flow: {
      title: t("packages.doc.flowTitle"),
      steps: [
        t("packages.doc.flow1"),
        t("packages.doc.flow2"),
        t("packages.doc.flow3"),
        t("packages.doc.flow4"),
      ],
    },
    examples: [
      {
        title: t("packages.doc.exampleTitle"),
        body: t("packages.doc.exampleBody"),
      },
    ],
    note: t("packages.doc.note"),
  };
}

export function balanceHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("balance.doc.walletTitle"),
        items: [
          t("balance.doc.itemMoney"),
          t("balance.doc.itemQuota"),
          t("balance.doc.itemCenti"),
        ],
      },
    ],
    examples: [
      {
        title: t("balance.doc.exampleTitle"),
        body: t("balance.doc.exampleBody"),
      },
    ],
    note: t("balance.doc.note"),
  };
}

export function logsHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("logs.doc.journalTitle"),
        body: t("logs.doc.journalBody"),
      },
      {
        title: t("logs.doc.scopeTitle"),
        items: [t("logs.doc.itemHot"), t("logs.doc.itemArchive")],
      },
    ],
    flow: {
      title: t("logs.doc.flowTitle"),
      steps: [
        t("logs.doc.flow1"),
        t("logs.doc.flow2"),
        t("logs.doc.flow3"),
        t("logs.doc.flow4"),
      ],
    },
    examples: [
      {
        title: t("logs.doc.exampleTitle"),
        body: t("logs.doc.exampleBody"),
      },
    ],
    note: t("logs.doc.note"),
  };
}
