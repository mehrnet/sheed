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

export function activePackageHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("activePackage.doc.title"),
        body: t("activePackage.doc.body"),
      },
    ],
    examples: [
      {
        title: t("activePackage.doc.exampleTitle"),
        body: t("activePackage.doc.exampleBody"),
      },
    ],
    note: t("activePackage.doc.note"),
  };
}

export function remainingHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("remaining.doc.title"),
        body: t("remaining.doc.body"),
        items: [t("remaining.doc.itemPackages"), t("remaining.doc.itemMetering")],
      },
    ],
    note: t("remaining.doc.note"),
  };
}

export function devicesHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("devices.doc.title"),
        body: t("devices.doc.body"),
        items: [t("devices.doc.itemActive"), t("devices.doc.itemZero")],
      },
    ],
    note: t("devices.doc.note"),
  };
}

export function assignmentHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("assignment.doc.title"),
        body: t("assignment.doc.body"),
      },
    ],
    flow: {
      title: t("assignment.doc.flowTitle"),
      steps: [
        t("assignment.doc.flow1"),
        t("assignment.doc.flow2"),
        t("assignment.doc.flow3"),
        t("assignment.doc.flow4"),
      ],
    },
    note: t("assignment.doc.note"),
  };
}

export function routingHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("routing.doc.title"),
        body: t("routing.doc.body"),
        items: [t("routing.doc.itemUnassigned"), t("routing.doc.itemJobs")],
      },
    ],
    note: t("routing.doc.note"),
  };
}

export function vouchersHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("vouchers.doc.title"),
        body: t("vouchers.doc.body"),
        items: [
          t("vouchers.doc.itemVoucher"),
          t("vouchers.doc.itemPackage"),
          t("vouchers.doc.itemBalance"),
        ],
      },
    ],
    flow: {
      title: t("vouchers.doc.flowTitle"),
      steps: [
        t("vouchers.doc.flow1"),
        t("vouchers.doc.flow2"),
        t("vouchers.doc.flow3"),
      ],
    },
    note: t("vouchers.doc.note"),
  };
}

export function nodesHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("nodes.doc.title"),
        body: t("nodes.doc.body"),
        items: [
          t("nodes.doc.itemState"),
          t("nodes.doc.itemSync"),
          t("nodes.doc.itemDrain"),
        ],
      },
    ],
    flow: {
      title: t("nodes.doc.flowTitle"),
      steps: [
        t("nodes.doc.flow1"),
        t("nodes.doc.flow2"),
        t("nodes.doc.flow3"),
        t("nodes.doc.flow4"),
      ],
    },
    note: t("nodes.doc.note"),
  };
}

export function inboundsHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("inbounds.doc.title"),
        body: t("inbounds.doc.body"),
        items: [
          t("inbounds.doc.itemAuthority"),
          t("inbounds.doc.itemSync"),
          t("inbounds.doc.itemProtocols"),
        ],
      },
    ],
    flow: {
      title: t("inbounds.doc.flowTitle"),
      steps: [
        t("inbounds.doc.flow1"),
        t("inbounds.doc.flow2"),
        t("inbounds.doc.flow3"),
        t("inbounds.doc.flow4"),
      ],
    },
    note: t("inbounds.doc.note"),
  };
}

export function outboundsHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("outbounds.doc.title"),
        body: t("outbounds.doc.body"),
        items: [
          t("outbounds.doc.itemAuthority"),
          t("outbounds.doc.itemSync"),
          t("outbounds.doc.itemProtocols"),
        ],
      },
    ],
    flow: {
      title: t("outbounds.doc.flowTitle"),
      steps: [
        t("outbounds.doc.flow1"),
        t("outbounds.doc.flow2"),
        t("outbounds.doc.flow3"),
        t("outbounds.doc.flow4"),
      ],
    },
    note: t("outbounds.doc.note"),
  };
}

export function productsHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("products.doc.title"),
        body: t("products.doc.body"),
        items: [
          t("products.doc.itemAuthority"),
          t("products.doc.itemSync"),
          t("products.doc.itemGrants"),
        ],
      },
    ],
    flow: {
      title: t("products.doc.flowTitle"),
      steps: [
        t("products.doc.flow1"),
        t("products.doc.flow2"),
        t("products.doc.flow3"),
        t("products.doc.flow4"),
      ],
    },
    note: t("products.doc.note"),
  };
}

export function apiTokensHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("apiTokens.doc.title"),
        body: t("apiTokens.doc.body"),
        items: [
          t("apiTokens.doc.itemSession"),
          t("apiTokens.doc.itemOnce"),
          t("apiTokens.doc.itemRevoke"),
        ],
      },
    ],
    note: t("apiTokens.doc.note"),
  };
}

export function packageActionsHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("packageActions.doc.burnTitle"),
        body: t("packageActions.doc.burnBody"),
      },
      {
        title: t("packageActions.doc.voidTitle"),
        body: t("packageActions.doc.voidBody"),
      },
      {
        title: t("packageActions.doc.quotaTitle"),
        body: t("packageActions.doc.quotaBody"),
      },
      {
        title: t("packageActions.doc.roamingTitle"),
        body: t("packageActions.doc.roamingBody"),
      },
    ],
    note: t("packageActions.doc.note"),
  };
}

export function userTableHintDetails(): HintDetails {
  return {
    sections: [
      {
        title: t("balance.infoTitle"),
        body: t("balance.info"),
      },
      {
        title: t("activePackage.infoTitle"),
        body: t("activePackage.info"),
      },
      {
        title: t("remaining.infoTitle"),
        body: t("remaining.info"),
      },
      {
        title: t("packages.infoTitle"),
        body: t("packages.info"),
      },
    ],
    note: t("packages.doc.note"),
  };
}
