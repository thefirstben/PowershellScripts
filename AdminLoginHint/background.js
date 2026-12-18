const RULE_IDS = [1, 2, 3, 4, 5];

function syncLoginHintRule() {
 chrome.identity.getProfileUserInfo({ accountStatus: "ANY" }, async (userInfo) => {
  if (chrome.runtime.lastError || !userInfo || !userInfo.email) {
   await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: RULE_IDS });
   return;
  }

  const rules = [
   {
    id: 1,
    priority: 1,
    action: {
     type: "redirect",
     redirect: {
      transform: {
       queryTransform: {
        addOrReplaceParams: [
         {
          key: "login_hint",
          value: userInfo.email,
          replaceOnly: false
         }
        ]
       }
      }
     }
    },
    condition: {
     urlFilter: "||login.microsoftonline.com/",
     resourceTypes: ["main_frame"]
    }
   },
   {
    id: 2,
    priority: 2,
    action: { type: "allowAllRequests" },
    condition: {
     urlFilter: "||login.microsoftonline.com/*login_hint=",
     isUrlFilterCaseSensitive: false,
     resourceTypes: ["main_frame"]
    }
   },
   {
    id: 3,
    priority: 2,
    action: { type: "allowAllRequests" },
    condition: {
     urlFilter: "||login.microsoftonline.com/*username=",
     isUrlFilterCaseSensitive: false,
     resourceTypes: ["main_frame"]
    }
   },
   {
    id: 4,
    priority: 2,
    action: { type: "allowAllRequests" },
    condition: {
     urlFilter: "||login.microsoftonline.com/*domain_hint=",
     isUrlFilterCaseSensitive: false,
     resourceTypes: ["main_frame"]
    }
   },
   {
    id: 5,
    priority: 2,
    action: { type: "allowAllRequests" },
    condition: {
     regexFilter: "^https?://([^/]*\\.)?login\\.microsoftonline\\.com/[^#]*[?&]login%5fhint(=|&|#|$)",
     isUrlFilterCaseSensitive: false,
     resourceTypes: ["main_frame"]
    }
   }
  ];

  await chrome.declarativeNetRequest.updateDynamicRules({
   removeRuleIds: RULE_IDS,
   addRules: rules
  });
 });
}

chrome.runtime.onInstalled.addListener(syncLoginHintRule);
chrome.runtime.onStartup.addListener(syncLoginHintRule);
chrome.identity.onSignInChanged.addListener(syncLoginHintRule);
syncLoginHintRule();
