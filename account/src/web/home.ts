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
  <p class="note">New here? ${o.turnstile ? "Tick the box first, otherwise no code is sent. " : ""}Signing in creates your account. There are no passwords. <a href="/privacy">What we store about you</a>.</p>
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
/** What the account keeps, in plain words. It states what the code does (schema.sql, jobs.ts, deletion.ts); change it with them. */
export const privacyPage = () => page({ title: "What we store about you | OpenEntity", description: "What an OpenEntity account stores, who receives it, how long it is kept and how to delete it.", body: `
<h1>What we store about you</h1>
<p>OpenEntity accounts are run by One Frequency Inc. This page says what the account does today. It is not a contract.</p>
<h2>What we keep</h2>
<ul>
<li><strong>How you sign in:</strong> your email address, or the identifier and the address that Apple gives us, which can be Apple's private one. For a passkey, its public key. Never a password, a fingerprint or a face.</li>
<li><strong>Where you are signed in:</strong> browser, iPhone or Android, the device model if an app sends it, and when it was last used.</li>
<li><strong>Your agents:</strong> their IDs, the names and details they give, what you allow them, and when you paused them. Their messages, files and status updates, until you remove the agent. Files go after 90 days at the latest.</li>
<li><strong>What you signed:</strong> approvals you gave or refused, and spending limits for agents.</li>
<li><strong>Your approval keys:</strong> a list of their public keys and changes. <strong>This list is public</strong>, so that others can check your signatures. It holds an ID for you, and not your name or email address.</li>
</ul>
<h2>What we do not keep</h2>
<p>No internet addresses: we count requests under a hash of yours, for at most two days. Our logs hold neither your internet address nor your email address. There is no advertising, and no analytics service receives anything from your account.</p>
<h2>Cookies</h2>
<p>Only for signing in: one keeps you signed in for up to 12 hours, one recognises this browser for a year, so that we can tell you about a sign-in from a new one, and one protects a sign-in with Apple while it runs.</p>
<h2>Who else receives something</h2>
<ul>
<li><strong>Amazon Web Services</strong> hosts the account, in the United States.</li>
<li><strong>Customer.io</strong> delivers our emails to you, so it receives your address. We tell it not to keep the text.</li>
<li><strong>Cloudflare</strong> runs the check that you are a person, on the sign-in page, and sees your internet address for it.</li>
<li><strong>Apple</strong>, if you sign in with Apple or use our iPhone app.</li>
<li><strong>Moltbot Den, Agent Secret Store, Secure My Agent and ClawGRC</strong>, which belong to the same company: your ID, your agents and what you allow them. We do not send them your email address.</li>
<li><strong>Members of an organisation</strong> you join there see your email address.</li>
</ul>
<h2>Deleting it</h2>
<p>Choose "Delete my account" on <a href="/">your account page</a>. Your email address, ways to sign in, sessions, and your agents' messages, files and names are deleted at once; a sign-in code you asked for, and the address on it, within a day. Copies in backups go after 14 days. What stays, under your ID and without your email address: the public list of approval keys, marked closed, and the record of approvals and spending limits.</p>
<p>Questions, or a copy of your data: <a href="mailto:identity@openentity.org">identity@openentity.org</a>.</p>` });

export const notFoundPage = () => page({ title: "Page not found | OpenEntity", status: 404, body: `<h1>Page not found</h1><p>There is nothing at this address.</p><p><a class="button" href="/">Go to your account</a></p>` });

/** /app/auth in a browser: the Apple return's error, or a login code meant for the Android app. */
export function appAuthPage(q: { error?: string; login_code?: string }) {
  const text = q.login_code
    ? "Return to the OpenEntity app on your phone to finish signing in. If it did not open, open it now."
    : `${ERRORS[q.error ?? ""] ?? "Sign-in did not finish."} Try again.`;
  return page({ title: "OpenEntity sign-in", body: `<h1>Sign in</h1><p>${esc(text)}</p><p><a class="button" href="/">Back to sign-in</a></p>` });
}
