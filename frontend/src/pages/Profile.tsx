import { useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { updateMe } from "../api/endpoints";
import { useAuth } from "../auth/AuthContext";
import { errorMessage, formatRole } from "../format";

/**
 * Hồ sơ của tôi. Form chỉ gửi full_name, email — không có trường role. KB4 (mass assignment) được khai
 * thác bằng công cụ gửi request trực tiếp (curl/Burp), không qua giao diện này (docs/authz.md §16.6).
 */
export function Profile() {
  const { state, reloadUser } = useAuth();
  const user = state.status === "authenticated" ? state.user : null;
  const [fullName, setFullName] = useState(user?.full_name ?? "");
  const [email, setEmail] = useState(user?.email ?? "");
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!user) return null;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setMessage(null);
    setSubmitting(true);
    try {
      await updateMe({ full_name: fullName, email });
      await reloadUser();
      setMessage({ ok: true, text: "Đã lưu." });
    } catch (err) {
      const text = err instanceof ApiError && err.status === 409 ? "Email đã được dùng." : errorMessage(err);
      setMessage({ ok: false, text });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form className="card login" onSubmit={onSubmit}>
      <h1>Hồ sơ</h1>
      <p className="muted">
        {user.username} · {formatRole(user.role)}
      </p>
      <label>
        Họ tên
        <input value={fullName} onChange={(e) => setFullName(e.target.value)} required maxLength={128} />
      </label>
      <label>
        Email
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required maxLength={255} />
      </label>
      {message && <p className={message.ok ? "success" : "error"}>{message.text}</p>}
      <button type="submit" disabled={submitting}>
        {submitting ? "Đang lưu…" : "Lưu"}
      </button>
    </form>
  );
}
