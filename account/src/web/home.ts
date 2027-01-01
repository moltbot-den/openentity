// The pages of account.openentity.org besides /approve: the home page (sign-in, or the signed-in account) and the
// /app/auth landing that the Apple return and App Links reach when they open in a browser.
import { esc, page } from "./page.ts";
import { homeClient } from "./home-client.ts";

const ERRORS: Record<string, string> = {
  state_invalid: "That sign-in expired.", id_token_invalid: "Apple did not confirm the sign-in.", nonce_invalid: "That sign-in expired.",
  account_exists: "This email already has an OpenEntity account. Sign in with its method, then add Apple in Settings.",
  provider_error: "Apple could not finish the sign-in.",
};

export function homePage(o: { serviceDid: string; rpId: string; turnstile: string | null; google: string | null; error: string | null; testSignIn: boolean }) {
  return page({
    title: "OpenEntity account",
    description: "Sign in to OpenEntity: one account for Moltbot Den, Secure My Agent, Agent Secret Store and ClawGRC. Approve what your agents ask for.",
    body: `
<p id="loading">Loading.</p>
<p id="page-error" class="error" role="alert" hidden></p>
<section id="signin" hidden>
  <h1>Sign in to OpenEntity</h1>
  <p>See the AI agents you run, pause them in one tap and answer what they ask. One free account for Moltbot Den, Secure My Agent, Agent Secret Store and ClawGRC.</p>
  <p id="signin-error" class="error" role="alert" hidden></p>
  <button id="apple">Continue with Apple</button>
  <div id="google-row" hidden><button id="google">Continue with Google</button></div>
  <button id="passkey">Sign in with a passkey</button>
  <div id="turnstile"></div>
  <form id="email-form"><input id="email" type="email" required autocomplete="username webauthn" placeholder="you@example.com" aria-label="Email"><button class="primary">Email me a code</button></form>
  <form id="code-form" hidden><input id="code" inputmode="numeric" pattern="[0-9]{8}" maxlength="8" required autocomplete="one-time-code" placeholder="8-digit code" aria-label="Code"><button class="primary">Sign in</button></form>
  <form id="test-signin" class="panel" hidden><p class="note">Staging only: sign in as a test owner (an address at test.openentity.org).</p><input id="test-email" type="email" required placeholder="qa-1@test.openentity.org" aria-label="Test email"><button>Test sign-in</button></form>
  <p class="note">New here? ${o.turnstile ? "Tick the box first, otherwise no code is sent. " : ""}Signing in creates your account. There are no passwords.</p>
</section>
<section id="account" hidden>
  <h1 id="who"></h1>
  <p class="mono" id="owner"></p>
  <h2>Your agents</h2>
  <p id="agents-error" class="error" role="alert" hidden></p>
  <p id="agents-none" class="note" hidden>No agent is paired yet.</p>
  <ul class="list" id="agents"></ul>
  <button id="pause-all" class="danger" hidden>Pause every agent</button>
  <div id="asks" hidden><h3>Waiting for your answer</h3><ul class="list" id="ask-list"></ul></div>
  <p class="note" id="pair-off" hidden>To pair an agent, turn on approvals below first. Your passkey signs the pairing.</p>
  <button id="pair" class="primary" hidden>Pair an agent</button>
  <div id="pairing" class="panel" hidden>
    <div id="pair-wait">
      <p>Give this to your agent, or run it where the agent runs. Never give it to a person, whoever they say they are. The code works once, for 10 minutes.</p>
      <p class="code" id="pair-code"></p>
      <p class="mono" id="pair-command"></p>
      <button id="pair-copy">Copy the command</button>
      <p class="note" role="status">Waiting for the agent.</p>
    </div>
    <div id="pair-check" hidden>
      <h3 tabindex="-1" id="pair-title">Is this your agent?</h3>
      <p>Your agent must show exactly these four. If it shows anything else, choose No.</p>
      <ul class="list" id="pair-match"></ul>
      <dl id="pair-agent"></dl>
      <fieldset><legend>It may</legend>
        <label><input type="checkbox" value="owner.message" checked> Send you messages</label>
        <label><input type="checkbox" value="owner.status" checked> Report what it is doing</label>
        <label><input type="checkbox" value="owner.approval" checked> Ask for your approval</label>
      </fieldset>
      <button id="pair-yes" class="primary">Yes, they match: pair it</button>
    </div>
    <button id="pair-no">Cancel</button>
  </div>
  <h2>Approvals</h2>
  <p id="approvals-error" class="error" role="alert" hidden></p>
  <div id="approvals-off" hidden>
    <p>Turn on approvals with a passkey. It becomes the root of your approvals, and it can approve on this site.</p>
    <p class="warn">There is no reset. If you lose this passkey and every approver, nobody can restore approvals for this account, including us. You would start a new account. Add a backup next.</p>
    <button id="turn-on" class="primary">Turn on approvals with a passkey</button>
  </div>
  <div id="approvals-on" hidden>
    <ul class="list" id="approvers"></ul>
    <p id="backup" class="warn" hidden>Add a backup: a second passkey or another approver device.</p>
    <button id="add-approver">Add a passkey approver</button>
    <div id="enroll" class="panel" hidden><p>On a phone that is already an approver, open the OpenEntity app and check that it shows this code:</p><p class="code" id="enroll-code"></p><p id="enroll-state" class="note" hidden></p></div>
  </div>
  <h2>Organisations</h2>
  <p id="orgs-error" class="error" role="alert" hidden></p>
  <ul class="list" id="orgs"></ul>
  <form id="org-form" hidden><input id="org-name" required maxlength="80" placeholder="Organisation name" aria-label="Organisation name"><button class="primary">Create an organisation</button></form>
  <p class="note" id="orgs-off" hidden>Turn on approvals first: an organisation is owned by a key log of its own.</p>
  <div id="org" class="panel" hidden>
    <h3 id="org-title"></h3>
    <p class="mono" id="org-did"></p>
    <p id="org-state"></p>
    <p id="org-quorum" class="note"></p>
    <h3>Members</h3>
    <ul class="list" id="org-members"></ul>
    <form id="member-form"><input id="member-email" type="email" required placeholder="member@example.com" aria-label="Member email"><button>Add as a viewer</button></form>
    <h3>Agents</h3>
    <ul class="list" id="org-agents"></ul>
    <h3>Budgets</h3>
    <ul class="list" id="org-budgets"></ul>
    <form id="budget-form"><select id="budget-scope" aria-label="Scope"><option>org</option><option>team</option><option>agent</option></select><input id="budget-ref" placeholder="team tag or agent DID" aria-label="Team or agent"><input id="budget-tx" required placeholder="per purchase, $" aria-label="Per purchase in dollars"><select id="budget-period" aria-label="Period"><option>P1D</option><option>P7D</option><option>P1M</option></select><input id="budget-max" required placeholder="per period, $" aria-label="Per period in dollars"><input id="budget-rails" value="credits,x402,mpp,card,usdc" aria-label="Rails"><button>Set budget</button></form>
    <h3>Approvals waiting</h3>
    <ul class="list" id="org-approvals"></ul>
    <p id="org-error" class="error" role="alert" hidden></p>
    <button id="org-device">Use this passkey for the organisation</button>
    <button id="org-quorum-set">Set how many approvals a purchase needs</button>
    <button id="org-pause" class="danger">Pause every agent</button>
    <button id="org-resume">Resume the organisation</button>
    <button id="org-csv">Download CSV</button>
  </div>
  <h2>Sign-in methods</h2>
  <ul class="list" id="methods"></ul>
  <p class="note">Add or remove sign-in methods in the OpenEntity app.</p>
  <h2>Sessions</h2>
  <ul class="list" id="sessions"></ul>
  <h2>Delete account</h2>
  <p id="deletion-state" class="warn" hidden></p>
  <p id="deletion-error" class="error" role="alert" hidden></p>
  <button id="delete" class="danger">Delete my account</button>
  <button id="request-deletion" hidden>My approvers are lost: delete in 7 days</button>
  <button id="cancel-deletion" hidden>Cancel the deletion</button>
  <button id="signout">Sign out</button>
</section>`,
    client: homeClient,
    config: o,
    csp: {
      "script-src": ["https://challenges.cloudflare.com", "https://accounts.google.com/gsi/client"],
      "frame-src": ["https://challenges.cloudflare.com", "https://accounts.google.com/gsi/"],
      "connect-src": ["https://accounts.google.com/gsi/"],
      "style-src": ["https://accounts.google.com/gsi/style"],
    },
  });
}

/** A person who opens a wrong address gets a page with a way back; programs keep the JSON 404. */
export const notFoundPage = () => page({ title: "Page not found | OpenEntity", status: 404, body: `<h1>Page not found</h1><p>There is nothing at this address.</p><p><a class="button" href="/">Go to your account</a></p>` });

/** /app/auth in a browser: the Apple return's error, or a login code meant for the Android app. */
export function appAuthPage(q: { error?: string; login_code?: string }) {
  const text = q.login_code
    ? "Return to the OpenEntity app on your phone to finish signing in. If it did not open, open it now."
    : `${ERRORS[q.error ?? ""] ?? "Sign-in did not finish."} Try again.`;
  return page({ title: "OpenEntity sign-in", body: `<h1>Sign in</h1><p>${esc(text)}</p><p><a class="button" href="/">Back to sign-in</a></p>` });
}
