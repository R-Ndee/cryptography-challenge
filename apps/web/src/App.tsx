import { useEffect, useRef, useState } from "react";
import { Link, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { api, getAccessToken, setAccessToken } from "./api";
import { io, type Socket } from "socket.io-client";
import { aesEncrypt, createAesKeyWraps, createKeyBackup, exportPublicSpki, fingerprintSpki, generateInspectorAesKey, generateRsaKeyPair, rewrapAesKey, importPublicRsa, aesDecrypt, unwrapAesKey } from "./crypto";
import { isValidUsername } from "./registration";
import { bootstrapSession, loginSession, requireGroupPublicKey, restoreAccountKeys, type AccountProfile } from "./session";

let inMemoryPrivateKey: CryptoKey | null = null;
let inMemoryPublicKey: CryptoKey | null = null;
const aesKeyCache = new Map<string, CryptoKey>();
const pendingEpochKeyLoads = new Map<string, Promise<CryptoKey>>();
const unavailableEpochKeys = new Set<string>();

async function getGroupEpochKey(groupId: string, epochId: string, privateKey: CryptoKey): Promise<CryptoKey> {
  const cacheKey = `${groupId}:${epochId}`;
  const cached = aesKeyCache.get(epochId);
  if (cached) return cached;
  if (unavailableEpochKeys.has(cacheKey)) throw new Error("Group key not shared yet. Ask the owner to use Share Key.");
  const pending = pendingEpochKeyLoads.get(cacheKey);
  if (pending) return pending;
  const request = api<{ wrappedKey: string }>(`/groups/${groupId}/epochs/${epochId}/key-wrap`)
    .then(async ({ wrappedKey }) => {
      const key = await unwrapAesKey(privateKey, wrappedKey);
      aesKeyCache.set(epochId, key);
      return key;
    })
    .catch((cause: unknown) => {
      const message = cause instanceof Error ? cause.message : "Could not load group key";
      if (message.includes("No wrapped key exists")) {
        unavailableEpochKeys.add(cacheKey);
        throw new Error("Group key not shared yet. Ask the owner to use Share Key.");
      }
      throw cause;
    })
    .finally(() => pendingEpochKeyLoads.delete(cacheKey));
  pendingEpochKeyLoads.set(cacheKey, request);
  return request;
}

function Protected({ user, keysReady, unlockError, onUnlocked, children }: {
  user: AccountProfile | null;
  keysReady: boolean;
  unlockError: string;
  onUnlocked: (keys: Awaited<ReturnType<typeof restoreAccountKeys>>) => void;
  children: React.ReactNode | ((account: AccountProfile) => React.ReactNode);
}) {
  if (!user) return <Navigate to="/login" replace />;
  if (!keysReady) return <Unlock user={user} error={unlockError} onUnlocked={onUnlocked} />;
  return <>{typeof children === "function" ? children(user) : children}</>;
}

function Register() {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const form = new FormData(event.currentTarget);
    const username = String(form.get("username") ?? "");
    if (!isValidUsername(username)) {
      setError("Username must be 3–32 characters and contain only letters, numbers, underscores, and periods.");
      return;
    }
    setBusy(true);
    try {
      const pair = await generateRsaKeyPair();
      const spki = await exportPublicSpki(pair.publicKey);
      const fingerprint = await fingerprintSpki(spki);
      const passphrase = String(form.get("passphrase"));
      const backup = await createKeyBackup(pair.privateKey, passphrase);
      await api("/auth/register", { method: "POST", body: JSON.stringify({
        email: form.get("email"), username, password: form.get("password"),
        displayName: form.get("displayName"),
        publicKey: { algorithm: "RSA-OAEP-3072-SHA256", spkiBase64Url: spki, usages: ["unwrapKey"], fingerprintSha256: fingerprint },
        keyBackup: backup
      }) });
      navigate("/login");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Registration failed"); }
    finally { setBusy(false); }
  }
  return <main className="auth"><section className="auth-card"><h1>CRYPTEX</h1><p>Secure account setup</p><form onSubmit={submit}>
    <label>Email<input name="email" type="email" required /></label>
    <label>Username<input name="username" minLength={3} maxLength={32} pattern="[a-zA-Z0-9_.]{3,32}" title="Use 3–32 letters, numbers, underscores, or periods." autoComplete="username" required /><small>Use 3–32 letters, numbers, underscores, or periods.</small></label>
    <label>Display name<input name="displayName" required /></label>
    <label>Password<input name="password" type="password" minLength={12} required /></label>
    <label>Private-key backup passphrase<input name="passphrase" type="password" minLength={12} required /></label>
    {error && <div className="error">{error}</div>}
    <button disabled={busy}>{busy ? "Generating RSA-3072…" : "Create secure account"}</button>
  </form><Link to="/login">Already registered? Login</Link></section></main>;
}

function Login({ onAuthenticated, onUnlocked, onUnlockFailed, notice }: {
  onAuthenticated: (account: AccountProfile) => void;
  onUnlocked: (keys: Awaited<ReturnType<typeof restoreAccountKeys>>) => void;
  onUnlockFailed: (message: string) => void;
  notice: string;
}) {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError("");
    const form = new FormData(event.currentTarget);
    try {
      const account = await loginSession(String(form.get("login")), String(form.get("password")));
      onAuthenticated(account);
      const passphrase = String(form.get("passphrase"));
      try {
        onUnlocked(await restoreAccountKeys(passphrase));
      } catch (cause) {
        const message = cause instanceof Error ? cause.message : "Could not unlock private key";
        onUnlockFailed(message);
        navigate("/");
        return;
      }
      navigate("/");
    } catch (cause) { setError(cause instanceof Error ? cause.message : "Login failed"); }
    finally { setBusy(false); }
  }
  return <main className="auth"><section className="auth-card"><h1>CRYPTEX</h1><p>Login and recover private key</p><form onSubmit={submit}>
    <label>Email or username<input name="login" required /></label>
    <label>Password<input name="password" type="password" required /></label>
    <label>Backup passphrase<input name="passphrase" type="password" required /></label>
    {(error || notice) && <div className="error">{error || notice}</div>}
    <button disabled={busy}>{busy ? "Recovering…" : "Login"}</button>
  </form><Link to="/register">Create account</Link></section></main>;
}

function Unlock({ user, error, onUnlocked }: {
  user: AccountProfile;
  error: string;
  onUnlocked: (keys: Awaited<ReturnType<typeof restoreAccountKeys>>) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(error);
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    const form = new FormData(event.currentTarget);
    try {
      onUnlocked(await restoreAccountKeys(String(form.get("passphrase") ?? "")));
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : "Could not unlock private key");
    } finally {
      setBusy(false);
    }
  }
  return <main className="auth"><section className="auth-card"><h1>CRYPTEX</h1><p>Welcome, {user.displayName}. Unlock your private key to continue.</p><form onSubmit={submit}>
    <label>Backup passphrase<input name="passphrase" type="password" autoComplete="current-password" required /></label>
    {message && <div className="error">{message}</div>}
    <button disabled={busy}>{busy ? "Unlocking…" : "Unlock private key"}</button>
  </form></section></main>;
}

type Group = { id: string; name: string; description?: string; role: string; lastMessage?: string | null; lastMessageAt?: string | null };
type PrivateConversation = {
  id: string;
  participantIds: string[];
  participants?: Array<{ id: string; username: string; displayName: string }>;
  lastMessage?: string | null;
  lastMessageAt?: string | null;
};
function InviteCodeDialog({ groupName, joinCode, onClose }: { groupName: string; joinCode: string; onClose: () => void }) {
  const [copyStatus, setCopyStatus] = useState("");
  async function copyCode() {
    try {
      await navigator.clipboard.writeText(joinCode);
      setCopyStatus("Invite code copied.");
    } catch {
      setCopyStatus("Copy was unavailable. Select and copy the code manually.");
    }
  }
  return <div className="modal-backdrop">
    <section className="invite-dialog" role="dialog" aria-modal="true" aria-labelledby="invite-title">
      <button className="modal-close" type="button" onClick={onClose} aria-label="Close invite code">×</button>
      <h2 id="invite-title">Invite to {groupName}</h2>
      <p>Save this code and share it only with people you want to invite. It is shown only once; if lost, regenerate it. Regenerating invalidates this code.</p>
      <code className="invite-code">{joinCode}</code>
      {copyStatus && <p role="status">{copyStatus}</p>}
      <div className="invite-actions"><button type="button" onClick={() => void copyCode()}>Copy code</button><button type="button" className="logout" onClick={onClose}>I saved it</button></div>
    </section>
  </div>;
}

function Dashboard({ user, onLogout }: { user: AccountProfile; onLogout: (reason?: string) => void }) {
  const navigate = useNavigate();
  const [groups, setGroups] = useState<Group[]>([]);
  const [newName, setNewName] = useState("");
  const [joinCode, setJoinCode] = useState("");
  const [participantId, setParticipantId] = useState("");
  const [privateChats, setPrivateChats] = useState<Array<{ id: string; participantIds: string[] }>>([]);
  const [status, setStatus] = useState("");
  const [inspector, setInspector] = useState("");
  const [invite, setInvite] = useState<{ groupName: string; joinCode: string } | null>(null);
  async function load() {
    try {
      setGroups(await api<Group[]>("/groups"));
      setPrivateChats(await api<Array<{ id: string; participantIds: string[] }>>("/private/conversations"));
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not load"); }
  }
  useEffect(() => { void load(); }, []);
  async function submitCreate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const publicKey = requireGroupPublicKey(inMemoryPrivateKey, inMemoryPublicKey);
      if (!user.publicKey?.id) throw new Error("Account public key is unavailable.");
      const { key: aesKey, wraps } = await createAesKeyWraps([{ userId: user.id, publicKey }]);
      const result = await api<{ id: string; activeEpochId: string; joinCode: string }>("/groups", { method: "POST", body: JSON.stringify({ name: newName, keyWraps: [{ publicKeyId: user.publicKey.id, wrappedKey: wraps[0].wrappedKey }] }) });
      aesKeyCache.set(result.activeEpochId, aesKey);
      setInvite({ groupName: newName, joinCode: result.joinCode });
      setStatus("Group created.");
      setInspector(`AES-256-GCM epoch key generated. Epoch ${result.activeEpochId.slice(0, 8)} active.`);
      await load();
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not create group"); }
  }
  async function joinGroup(event: React.FormEvent) {
    event.preventDefault();
    try {
      await api("/groups/join", { method: "POST", body: JSON.stringify({ joinCode }) });
      setStatus("Joined group. The owner must provide a wrap for the current epoch.");
      await load();
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not join"); }
  }
  async function createPrivate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const conversation = await api<{ id: string }>("/private/conversations", { method: "POST", body: JSON.stringify({ participantId }) });
      setStatus("Private conversation created.");
      navigate(`/private/${conversation.id}`);
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not create private chat"); }
  }
  async function logout() {
    let failure: string | undefined;
    try {
      await api("/auth/logout", { method: "POST" });
    } catch {
      failure = "Signed out locally, but the server could not confirm refresh-session revocation.";
    }
    onLogout(failure);
    navigate("/login");
  }
  return <main className="shell"><aside><h1>CRYPTEX</h1><nav><Link to="/">Chats</Link><Link to="/inspector">Encryption Inspector</Link></nav><button className="logout" onClick={logout}>Logout</button></aside><section className="content">
    <h2>Groups</h2>
    <form className="inline" onSubmit={submitCreate}><input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="New group name" required /><button>Create</button></form>
    <form className="inline" onSubmit={joinGroup}><input value={joinCode} onChange={(e) => setJoinCode(e.target.value)} placeholder="Join code" required /><button>Join</button></form>
    <form className="inline" onSubmit={createPrivate}><input value={participantId} onChange={(e) => setParticipantId(e.target.value)} placeholder="Recipient user UUID" required /><button>New private chat</button></form>
    {status && <div className="notice">{status}</div>}
    <div className="group-grid">{groups.map((group) => <Link className="card" key={group.id} to={`/groups/${group.id}`}><strong>{group.name}</strong><span>{group.role}</span></Link>)}</div>
    <h2>Private chats</h2>
    <div className="group-grid">{privateChats.map((chat) => <Link className="card" key={chat.id} to={`/private/${chat.id}`}><strong>Private conversation</strong><span>{chat.participantIds.join(", ")}</span></Link>)}</div>
  </section><aside className="inspector-preview"><h3>Encryption inspector</h3><p>{inspector || "Create or open a chat to inspect verified encryption metadata."}</p></aside>{invite && <InviteCodeDialog groupName={invite.groupName} joinCode={invite.joinCode} onClose={() => setInvite(null)} />}</main>;
}

function Chat({ type }: { type: "group" | "private" }) {
  const navigate = useNavigate();
  const [draft, setDraft] = useState("");
  const [encryptedMode, setEncryptedMode] = useState(true);
  const [sending, setSending] = useState(false);
  const [messages, setMessages] = useState<Array<{ id: string; isEncrypted: boolean; content?: string | null; ciphertext?: string | null; iv?: string | null; senderId: string; epochId?: string; keyWrap?: string | null; createdBucket?: number; createdAt?: string }>>([]);
  const endOfMessages = useRef<HTMLDivElement>(null);
  const [output, setOutput] = useState<Array<{ id: string; text: string; error?: string }>>([]);
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [detailsOpen, setDetailsOpen] = useState(false);
  const path = window.location.pathname;
  const id = path.split("/").pop()!;
  const [epochId, setEpochId] = useState("");
  const [members, setMembers] = useState<Array<{ id: string; username: string; displayName: string; role: string; status: "active" | "revoked"; removedAt: string | null }>>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [privateChats, setPrivateChats] = useState<PrivateConversation[]>([]);
  const [ownerId, setOwnerId] = useState("");
  const [meId, setMeId] = useState("");
  const [groupName, setGroupName] = useState("");
  const [groupDescription, setGroupDescription] = useState("");
  const [epochGeneration, setEpochGeneration] = useState<number | null>(null);
  const [lastRotatedAt, setLastRotatedAt] = useState<string | null>(null);
  const [inviteCode, setInviteCode] = useState("");
  async function loadConversationSidebar(): Promise<void> {
    const [groupItems, privateItems] = await Promise.all([
      api<Group[]>("/groups"),
      api<PrivateConversation[]>("/private/conversations")
    ]);
    setGroups(groupItems);
    setPrivateChats(privateItems);
  }
  async function cacheEpochKey(targetEpochId: string): Promise<void> {
    setEpochId(targetEpochId);
    if (!targetEpochId || aesKeyCache.has(targetEpochId) || !inMemoryPrivateKey) return;
    try {
      await getGroupEpochKey(id, targetEpochId, inMemoryPrivateKey);
      setStatus("The new group epoch key was received securely.");
    } catch (cause) {
      setStatus(cause instanceof Error ? cause.message : "Could not load group key");
    }
  }
  useEffect(() => {
    let socket: Socket | null = null;
    if (getAccessToken()) {
      socket = io("http://localhost:4000", { auth: { token: getAccessToken() } });
      if (type === "group") socket.emit("chat:join_group", { groupId: id });
      else socket.emit("chat:join_private", { conversationId: id });
      socket.on("chat:group_message", () => { void load(); void loadConversationSidebar(); });
      socket.on("chat:private_message", () => { void load(); void loadConversationSidebar(); });
      socket.on("chat:epoch_rotated", (payload: { epochId: string }) => {
        void cacheEpochKey(payload.epochId);
      });
      socket.on("chat:membership_removed", (payload: { removedUserId: string; activeEpochId: string }) => {
        if (payload.removedUserId === meId) navigate("/");
        else void cacheEpochKey(payload.activeEpochId).then(load);
      });
      socket.on("chat:key_wrap_available", (payload: { groupId: string; epochId: string }) => {
        if (payload.groupId !== id) return;
        unavailableEpochKeys.delete(`${id}:${payload.epochId}`);
        void cacheEpochKey(payload.epochId);
      });
    }
    return () => { socket?.disconnect(); };
  }, [id, type, meId]);
  useEffect(() => {
    if (type !== "group") return;
    void api<{ activeEpochId: string; name: string; description?: string | null; activeEpochGeneration: number | null; lastRotatedAt: string | null }>(`/groups/${id}`).then(async (group) => {
      setGroupName(group.name);
      setGroupDescription(group.description ?? "");
      setEpochGeneration(group.activeEpochGeneration);
      setLastRotatedAt(group.lastRotatedAt);
      await cacheEpochKey(group.activeEpochId);
    }).catch((cause) => setStatus(cause instanceof Error ? cause.message : "Could not load group"));
  }, [id, type]);
  useEffect(() => {
    void loadConversationSidebar().catch((cause) => setStatus(cause instanceof Error ? cause.message : "Could not load conversations"));
  }, [id, type]);
  useEffect(() => {
    localStorage.setItem(`cryptex:last-read:${id}`, String(Date.now()));
  }, [id]);
  async function load() {
    try {
      const pathName = type === "group" ? `/groups/${id}/messages` : `/private/conversations/${id}/messages`;
      const data = await api<{ items: typeof messages }>(pathName);
      setMessages([...data.items].reverse());
      const me = await api<{ id: string }>("/users/me");
      setMeId(me.id);
      if (type === "group") {
        const group = await api<{ ownerId: string; activeEpochId: string; name: string; description?: string | null; activeEpochGeneration: number | null; lastRotatedAt: string | null }>(`/groups/${id}`);
        const memberList = await api<typeof members>(`/groups/${id}/members`);
        setOwnerId(group.ownerId);
        setGroupName(group.name);
        setGroupDescription(group.description ?? "");
        setMembers(memberList);
        setEpochGeneration(group.activeEpochGeneration);
        setLastRotatedAt(group.lastRotatedAt);
        if (group.activeEpochId !== epochId) await cacheEpochKey(group.activeEpochId);
      }
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not load messages"); }
  }
  useEffect(() => { void load(); }, [id, type]);
  useEffect(() => { endOfMessages.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [messages, output]);
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft.trim() || sending) return;
    setSending(true);
    try {
      const me = await api<{ id: string }>("/users/me");
      const messageId = crypto.randomUUID();
      const createdBucket = Math.floor(Date.now() / 60000);
      const plaintextSize = new TextEncoder().encode(draft).length;
      if (!encryptedMode) {
        await api(type === "group" ? `/groups/${id}/messages` : `/private/conversations/${id}/messages`, {
          method: "POST",
          body: JSON.stringify({ id: messageId, isEncrypted: false, content: draft, createdBucket })
        });
        setDraft("");
        setStatus("Plain message sent to conversation members.");
        await load();
        await loadConversationSidebar();
        return;
      }
      if (!inMemoryPrivateKey) throw new Error("Unlock your private key before sending an encrypted message.");
      if (type === "group") {
        if (!epochId) throw new Error("KEY_NOT_AVAILABLE");
        const aesKey = aesKeyCache.get(epochId);
        if (!aesKey) throw new Error("Group encryption key not available. Ask the owner to share the current key.");
        const aadText = `CRYPTEX/AES-GCM/v1
groupId=${id}
epochId=${epochId}
senderId=${me.id}
messageId=${messageId}
createdBucket=${createdBucket}`;
        const envelope = await aesEncrypt(aesKey, draft, aadText);
        const aadDigest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(aadText));
        await api(`/groups/${id}/messages`, { method: "POST", body: JSON.stringify({
          isEncrypted: true,
          id: messageId,
          epochId,
          ciphertext: envelope.ciphertext,
          iv: envelope.iv,
          aadHash: Array.from(new Uint8Array(aadDigest)).map((b) => b.toString(16).padStart(2, "0")).join(""),
          createdBucket,
          cipherVersion: "AES-GCM-v1",
          plaintextSize
        }) });
        setDraft("");
        setStatus("Group message encrypted and delivered.");
        await load();
        await loadConversationSidebar();
        return;
      }
      const conversations = await api<Array<{ id: string; participantIds: string[] }>>("/private/conversations");
      const conversation = conversations.find((item) => item.id === id);
      const recipientId = conversation?.participantIds.find((participant) => participant !== me.id);
      if (!recipientId) throw new Error("Recipient public key not available");
      const recipientKey = await api<{ id: string; spkiBase64Url: string }>(`/users/${recipientId}/public-key`);
      const publicKey = await importPublicRsa(recipientKey.spkiBase64Url);
      const senderPublic = await api<{ id: string; spkiBase64Url: string }>(`/users/${me.id}/public-key`);
      const senderPublicKey = await importPublicRsa(senderPublic.spkiBase64Url);
      const { key: aesKey, wraps } = await createAesKeyWraps([
        { userId: me.id, publicKey: senderPublicKey },
        { userId: recipientId, publicKey }
      ]);
      const aadText = `CRYPTEX/AES-GCM/v1\nconversationId=${id}\nsenderId=${me.id}\nmessageId=${messageId}\ncreatedBucket=${createdBucket}`;
      const envelope = await aesEncrypt(aesKey, draft, aadText);
      const aadDigest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(aadText));
      await api(`/private/conversations/${id}/messages`, { method: "POST", body: JSON.stringify({
        id: messageId, isEncrypted: true, ciphertext: envelope.ciphertext, iv: envelope.iv, createdBucket,
        aadHash: Array.from(new Uint8Array(aadDigest)).map((b) => b.toString(16).padStart(2, "0")).join(""),
        cipherVersion: "AES-GCM-v1", plaintextSize,
        keyWraps: [
          { recipientUserId: me.id, publicKeyId: senderPublic.id, wrappedKey: wraps[0].wrappedKey, wrapAlgorithm: "RSA-OAEP-3072-SHA256" },
          { recipientUserId: recipientId, publicKeyId: recipientKey.id, wrappedKey: wraps[1].wrappedKey, wrapAlgorithm: "RSA-OAEP-3072-SHA256" }
        ]
      }) });
      setDraft(""); setStatus("Private message encrypted and delivered."); await load(); await loadConversationSidebar();
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Send failed"); }
    finally { setSending(false); }
  }
  async function decryptMessage(message: (typeof messages)[number]) {
    try {
      if (!inMemoryPrivateKey) throw new Error("Private key unavailable");
      if (!message.isEncrypted) throw new Error("This is a plain message and does not need decryption.");
      if (!message.ciphertext || !message.iv) throw new Error("Encrypted message is missing ciphertext metadata.");
      if (type === "group") {
        if (!message.epochId) throw new Error("KEY_NOT_AVAILABLE");
        const aesKey = await getGroupEpochKey(id, message.epochId, inMemoryPrivateKey);
        const aadText = `CRYPTEX/AES-GCM/v1
groupId=${id}
epochId=${message.epochId}
senderId=${message.senderId}
messageId=${message.id}
createdBucket=${message.createdBucket ?? 0}`;
        const text = await aesDecrypt(aesKey, message.ciphertext, message.iv, aadText);
        setOutput((current) => [...current.filter((item) => item.id !== message.id), { id: message.id, text }]);
        return;
      }
      if (!message.keyWrap) throw new Error("KEY_NOT_AVAILABLE");
      const aesKey = await unwrapAesKey(inMemoryPrivateKey, message.keyWrap);
      const createdBucket = message.createdBucket ?? 0;
      const aadText = `CRYPTEX/AES-GCM/v1\nconversationId=${id}\nsenderId=${message.senderId}\nmessageId=${message.id}\ncreatedBucket=${createdBucket}`;
      const text = await aesDecrypt(aesKey, message.ciphertext, message.iv, aadText);
      setOutput((current) => [...current.filter((item) => item.id !== message.id), { id: message.id, text }]);
    } catch (cause) {
      const reason = cause instanceof Error ? cause.message : "Unknown decryption error";
      setOutput((current) => [...current.filter((item) => item.id !== message.id), { id: message.id, text: "", error: reason }]);
      setStatus(`DECRYPTION_FAILED: ${reason}`);
    }
  }
  async function removeMember(memberId: string) {
    const target = members.find((member) => member.id === memberId);
    if (!target || target.status !== "active") return;
    if (!window.confirm(`Revoke ${target.displayName}'s group access and rotate the key for all remaining members?`)) return;
    if (!inMemoryPublicKey || !inMemoryPrivateKey) { setStatus("Generate/load the current group key before rotation."); return; }
    try {
      const activeMembers = members.filter((member) => member.id !== memberId && member.status === "active");
      const recipients: Array<{ userId: string; publicKey: CryptoKey }> = [];
      const keys: Array<{ userId: string; publicKeyId: string }> = [];
      for (const member of activeMembers) {
        const key = await api<{ id: string; spkiBase64Url: string }>(`/users/${member.id}/public-key`);
        recipients.push({ userId: member.id, publicKey: await importPublicRsa(key.spkiBase64Url) });
        keys.push({ userId: member.id, publicKeyId: key.id });
      }
      const generated = await createAesKeyWraps(recipients);
      const keyWraps = generated.wraps.map((wrap, index) => ({ ...keys[index], wrappedKey: wrap.wrappedKey }));
      const rotation = await api<{ activeEpochId: string }>(`/groups/${id}/members/${memberId}`, {
        method: "DELETE",
        body: JSON.stringify({ keyWraps })
      });
      aesKeyCache.set(rotation.activeEpochId, generated.key);
      setEpochId(rotation.activeEpochId);
      unavailableEpochKeys.clear();
      setStatus("Access revoked. A new key epoch was created for remaining active members.");
      await load();
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not remove member"); }
  }
  async function shareMemberKey(memberId: string) {
    try {
      if (!inMemoryPrivateKey) throw new Error("Unlock your private key before sharing the group key.");
      if (!epochId) throw new Error("KEY_NOT_AVAILABLE");
      const publicKey = await api<{ id: string; spkiBase64Url: string }>(`/users/${memberId}/public-key`);
      const rsaKey = await importPublicRsa(publicKey.spkiBase64Url);
      const ownerWrap = await api<{ wrappedKey: string }>(`/groups/${id}/epochs/${epochId}/key-wrap`);
      const wrappedKey = await rewrapAesKey(inMemoryPrivateKey, ownerWrap.wrappedKey, rsaKey);
      await api(`/groups/${id}/key-wraps`, { method: "POST", body: JSON.stringify({
        epochId,
        userId: memberId,
        publicKeyId: publicKey.id,
        wrappedKey
      }) });
      unavailableEpochKeys.delete(`${id}:${epochId}`);
      setStatus("Current epoch key shared with member.");
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not share key"); }
  }
  async function regenerateInviteCode() {
    try {
      const result = await api<{ joinCode: string }>(`/groups/${id}/invite-code/regenerate`, { method: "POST" });
      setInviteCode(result.joinCode);
      setStatus("A new invite code was created. The previous code is no longer valid.");
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not regenerate invite code"); }
  }
  async function rotateGroupKey() {
    if (!inMemoryPublicKey || !inMemoryPrivateKey) { setStatus("Unlock your private key before rotating the group key."); return; }
    if (!window.confirm("Rotate the group key for all active members?")) return;
    try {
      const activeMembers = members.filter((member) => member.status === "active");
      const recipients: Array<{ userId: string; publicKey: CryptoKey }> = [];
      const keys: Array<{ userId: string; publicKeyId: string }> = [];
      for (const member of activeMembers) {
        const key = await api<{ id: string; spkiBase64Url: string }>(`/users/${member.id}/public-key`);
        recipients.push({ userId: member.id, publicKey: await importPublicRsa(key.spkiBase64Url) });
        keys.push({ userId: member.id, publicKeyId: key.id });
      }
      const generated = await createAesKeyWraps(recipients);
      const keyWraps = generated.wraps.map((wrap, index) => ({ ...keys[index], wrappedKey: wrap.wrappedKey }));
      const rotation = await api<{ epochId: string }>(`/groups/${id}/rotate`, { method: "POST", body: JSON.stringify({ keyWraps }) });
      aesKeyCache.set(rotation.epochId, generated.key);
      setEpochId(rotation.epochId);
      unavailableEpochKeys.clear();
      setStatus("A new group key was created and wrapped for every active member.");
      await load();
    } catch (cause) { setStatus(cause instanceof Error ? cause.message : "Could not rotate group key"); }
  }
  const privateChat = privateChats.find((chat) => chat.id === id);
  const otherParticipant = privateChat?.participants?.find((participant) => participant.id !== meId);
  const title = type === "group" ? groupName || "Group conversation" : otherParticipant?.displayName || "Private conversation";
  const subtitle = type === "group"
    ? `${members.filter((member) => member.status === "active").length || 0} active members`
    : otherParticipant ? `@${otherParticipant.username}` : "End-to-end encrypted conversation";
  const filteredGroups = groups.filter((group) => group.name.toLocaleLowerCase().includes(search.toLocaleLowerCase()));
  const filteredPrivate = privateChats.filter((chat) => {
    const person = chat.participants?.find((participant) => participant.id !== meId);
    return `${person?.displayName ?? ""} ${person?.username ?? ""}`.toLocaleLowerCase().includes(search.toLocaleLowerCase());
  });
  const avatarText = title.slice(0, 2).toLocaleUpperCase();
  return <main className={`messenger ${detailsOpen ? "with-details" : ""}`}>
    <aside className="conversation-sidebar">
      <div className="sidebar-brand"><Link to="/" className="brand-mark">C</Link><div><strong>CRYPTEX</strong><small>Private conversations</small></div></div>
      <label className="conversation-search"><span aria-hidden="true">⌕</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search conversations" aria-label="Search conversations" /></label>
      <div className="conversation-list">
        <p className="list-heading">GROUPS <Link to="/" aria-label="Create or join a group">+</Link></p>
        {filteredGroups.map((group) => {
          const lastRead = Number(localStorage.getItem(`cryptex:last-read:${group.id}`) ?? 0);
          const unread = group.id !== id && !!group.lastMessageAt && Date.parse(group.lastMessageAt) > lastRead;
          return <Link key={group.id} to={`/groups/${group.id}`} className={`conversation-item ${type === "group" && group.id === id ? "selected" : ""}`}>
          <span className="conversation-avatar group-avatar">{group.name.slice(0, 2).toUpperCase()}</span><span className="conversation-copy"><strong>{group.name}</strong><small>{group.lastMessage || (group.role === "owner" ? "Group owner" : "Group conversation")}</small></span>
          <span className="conversation-trailing">{group.lastMessageAt && <time>{new Date(group.lastMessageAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</time>}{unread && <i className="unread-dot" aria-label="Unread messages" />}</span>
        </Link>})}
        <p className="list-heading">PRIVATE CHATS <Link to="/" aria-label="Start a private chat">+</Link></p>
        {filteredPrivate.map((chat) => {
          const person = chat.participants?.find((participant) => participant.id !== meId);
          const name = person?.displayName || `Contact ${chat.participantIds.find((participant) => participant !== meId)?.slice(0, 8) ?? ""}`;
          const lastRead = Number(localStorage.getItem(`cryptex:last-read:${chat.id}`) ?? 0);
          const unread = chat.id !== id && !!chat.lastMessageAt && Date.parse(chat.lastMessageAt) > lastRead;
          return <Link key={chat.id} to={`/private/${chat.id}`} className={`conversation-item ${type === "private" && chat.id === id ? "selected" : ""}`}>
            <span className="conversation-avatar">{name.slice(0, 2).toUpperCase()}</span><span className="conversation-copy"><strong>{name}</strong><small>{chat.lastMessage || (person ? `@${person.username}` : "Private chat")}</small></span>
            <span className="conversation-trailing">{chat.lastMessageAt && <time>{new Date(chat.lastMessageAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</time>}{unread && <i className="unread-dot" aria-label="Unread messages" />}</span>
          </Link>;
        })}
        {!filteredGroups.length && !filteredPrivate.length && <p className="empty-sidebar">No conversations found.</p>}
      </div>
      <div className="sidebar-footer"><Link to="/">Manage chats</Link><Link to="/inspector">Encryption Inspector</Link></div>
    </aside>
    <section className="chat-main">
      <header className="chat-header">
        <Link className="mobile-back" to="/" aria-label="Back to conversations">‹</Link>
        <span className={`conversation-avatar header-avatar ${type === "group" ? "group-avatar" : ""}`}>{avatarText}</span>
        <div className="header-title"><strong>{title}</strong><small>{subtitle}</small></div>
        {type === "group" && <button className="icon-button details-trigger" onClick={() => setDetailsOpen((open) => !open)} aria-label="Group details">ⓘ</button>}
      </header>
      <section className="messages" aria-label="Conversation messages">
        {messages.length === 0 && <div className="empty-chat"><span>✦</span><h2>Start the conversation</h2><p>Messages stay between the people who belong here.</p></div>}
        {messages.map((message) => {
          const result = output.find((item) => item.id === message.id);
          const own = message.senderId === meId;
          return <article className={`message-row ${own ? "own-message" : ""}`} key={message.id}>
            <div className="message-bubble">
              <p>{message.isEncrypted ? result?.error ? "Unable to decrypt this message." : result?.text ?? "Encrypted message" : message.content}</p>
              <div className="message-meta">
                {message.isEncrypted
                  ? result?.error
                    ? <span className="message-security error" title={result.error}>Decryption failed</span>
                    : result
                      ? <span className="message-security">Encrypted · decrypted</span>
                      : <button className="decrypt-action" type="button" onClick={() => void decryptMessage(message)}>Verify &amp; decrypt</button>
                  : <span className="message-security">Plain message</span>}
                <time>{message.createdAt ? new Date(message.createdAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : ""}</time>
              </div>
              {result?.error && <small className="decryption-reason">{result.error}</small>}
            </div>
          </article>;
        })}
        <div ref={endOfMessages} />
      </section>
      {status && <div className="chat-status" role="status">{status}</div>}
      <form className="composer" onSubmit={submit}>
        <label className={`mode-switch ${encryptedMode ? "secure-mode" : ""}`}>
          <input type="checkbox" checked={encryptedMode} onChange={(event) => setEncryptedMode(event.target.checked)} />
          <span className="mode-indicator">{encryptedMode ? "🔒" : "○"}</span>
          <span>{encryptedMode ? "Encrypted" : "Plain"}</span>
        </label>
        <textarea value={draft} onChange={(event) => setDraft(event.target.value)} onKeyDown={(event) => {
          if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); event.currentTarget.form?.requestSubmit(); }
        }} placeholder={encryptedMode ? "Write an encrypted message…" : "Write a message…"} aria-label="Message" />
        <button className="send-button" disabled={sending || !draft.trim()} aria-label={sending ? "Sending message" : "Send message"}>{sending ? "Sending…" : "Send"}</button>
      </form>
    </section>
    {detailsOpen && type === "group" && <aside className="group-details">
      <div className="details-heading"><h2>Group details</h2><button className="icon-button" onClick={() => setDetailsOpen(false)} aria-label="Close group details">×</button></div>
      <div className="group-summary"><span className="conversation-avatar group-avatar large-avatar">{avatarText}</span><h3>{groupName}</h3>{groupDescription && <p>{groupDescription}</p>}<p>{subtitle}</p></div>
      <dl className="epoch-info"><div><dt>Active epoch</dt><dd>{epochGeneration ?? "—"}</dd></div><div><dt>Last key rotation</dt><dd>{lastRotatedAt ? new Date(lastRotatedAt).toLocaleString() : "No rotation yet"}</dd></div></dl>
      <div className="details-member-heading"><h3>Members</h3><span>{members.filter((member) => member.status === "active").length} active</span></div>
      <div className="details-members">{members.map((member) => <div className="detail-member" key={member.id}>
        <span className="conversation-avatar small-avatar">{member.displayName.slice(0, 2).toUpperCase()}</span>
        <span className="conversation-copy"><strong>{member.displayName}{member.id === meId ? " (you)" : ""}</strong><small>{member.role === "owner" ? "Group owner" : member.status === "revoked" ? "Access revoked" : "Member"}</small></span>
        <span className={`member-state ${member.status}`}>{member.status === "active" ? "Active" : "Revoked"}</span>
        {ownerId === meId && member.id !== meId && member.status === "active" && <div className="member-actions"><button type="button" onClick={() => void shareMemberKey(member.id)}>Share key</button><button type="button" className="danger" onClick={() => void removeMember(member.id)}>Revoke &amp; rotate</button></div>}
      </div>)}</div>
      {ownerId === meId && <div className="owner-actions"><button type="button" onClick={() => void rotateGroupKey()}>Rotate group key</button><button type="button" className="secondary-button" onClick={() => void regenerateInviteCode()}>Regenerate invite code</button></div>}
    </aside>}
    {inviteCode && <InviteCodeDialog groupName={groupName} joinCode={inviteCode} onClose={() => setInviteCode("")} />}
  </main>;
}

function Inspector() {
  const [plain, setPlain] = useState("Cryptography is real.");
  const [result, setResult] = useState<Record<string, string>>({});
  const [verified, setVerified] = useState("");
  async function run() {
    const aesKey = await generateInspectorAesKey();
    const ivA = crypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode("CRYPTEX/DEMO/AES-GCM/v1");
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: ivA, additionalData: aad, tagLength: 128 }, aesKey, new TextEncoder().encode(plain));
    const raw = await crypto.subtle.exportKey("raw", aesKey);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivA, additionalData: aad, tagLength: 128 }, aesKey, ciphertext);
    setResult({ aesKey: Array.from(new Uint8Array(raw)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 64), iv: Array.from(ivA).map((b) => b.toString(16).padStart(2, "0")).join(""), ciphertext: Array.from(new Uint8Array(ciphertext)).map((b) => b.toString(16).padStart(2, "0")).join("") });
    setVerified(new TextDecoder().decode(decrypted) === plain ? "PASSED — AES-GCM tag authenticated" : "FAILED");
  }
  return <main className="inspector"><Link to="/">← Back</Link><h1>Encryption Inspector</h1><p className="warning">Demo values only. Production private keys and AES keys are never displayed.</p><label>Plaintext<textarea value={plain} onChange={(e) => setPlain(e.target.value)} /></label><button onClick={run}>Run real AES-256-GCM</button>{Object.entries(result).map(([key, value]) => <section key={key}><h3>{key}</h3><code>{value}</code></section>)}<div className="notice">{verified}</div></main>;
}

export default function App() {
  const [bootstrapping, setBootstrapping] = useState(true);
  const [user, setUser] = useState<AccountProfile | null>(null);
  const [keysReady, setKeysReady] = useState(false);
  const [unlockError, setUnlockError] = useState("");
  const [authNotice, setAuthNotice] = useState("");

  function clearInMemorySession(): void {
    setAccessToken("");
    inMemoryPrivateKey = null;
    inMemoryPublicKey = null;
    aesKeyCache.clear();
    setUser(null);
    setKeysReady(false);
    setUnlockError("");
  }

  function acceptUnlockedKeys(keys: Awaited<ReturnType<typeof restoreAccountKeys>>): void {
    inMemoryPrivateKey = keys.privateKey;
    inMemoryPublicKey = keys.publicKey;
    setUser(keys.account);
    setKeysReady(true);
    setUnlockError("");
  }

  useEffect(() => {
    const handleExpired = () => clearInMemorySession();
    window.addEventListener("cryptex:session-expired", handleExpired);
    void bootstrapSession()
      .then((account) => setUser(account))
      .catch(() => clearInMemorySession())
      .finally(() => setBootstrapping(false));
    return () => window.removeEventListener("cryptex:session-expired", handleExpired);
  }, []);

  if (bootstrapping) return <main className="auth"><section className="auth-card"><h1>CRYPTEX</h1><p>Restoring session…</p></section></main>;

  const protectedPage = (children: React.ReactNode | ((account: AccountProfile) => React.ReactNode)) => (
    <Protected user={user} keysReady={keysReady} unlockError={unlockError} onUnlocked={acceptUnlockedKeys}>
      {children}
    </Protected>
  );
  return <Routes>
    <Route path="/register" element={<Register />} />
    <Route path="/login" element={<Login
      onAuthenticated={(account) => { setUser(account); setUnlockError(""); setAuthNotice(""); }}
      onUnlocked={acceptUnlockedKeys}
      onUnlockFailed={setUnlockError}
      notice={authNotice}
    />} />
    <Route path="/" element={protectedPage((account) => <Dashboard user={account} onLogout={(reason) => { clearInMemorySession(); setAuthNotice(reason ?? ""); }} />)} />
    <Route path="/groups/:id" element={protectedPage(<Chat type="group" />)} />
    <Route path="/private/:id" element={protectedPage(<Chat type="private" />)} />
    <Route path="/inspector" element={protectedPage(<Inspector />)} />
  </Routes>;
}
