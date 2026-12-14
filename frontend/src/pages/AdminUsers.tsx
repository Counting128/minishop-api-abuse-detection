import { useEffect, useState } from "react";

import { changeRole, listUsers, ROLES, unlockUser, type AdminUser, type LockInfo, type Role } from "../api/endpoints";
import { useAuth } from "../auth/AuthContext";
import { errorMessage, formatDate, formatLockReason, formatRole } from "../format";

/** Lý do khóa, luật Wazuh gây khóa, lúc khóa, và khóa tạm hay đến khi admin mở (tuần 9). */
function LockDetail({ lock }: { lock: LockInfo }) {
  const until =
    lock.expires_in_s === null ? "đến khi admin mở khóa" : `tự mở sau ${Math.ceil(lock.expires_in_s / 60)} phút`;
  return (
    <div className="muted">
      {formatLockReason(lock.reason)}
      {lock.rule_id && ` · luật ${lock.rule_id}`}
      {lock.since && ` · lúc ${formatDate(lock.since)}`}
      {` · ${until}`}
    </div>
  );
}

/** Quản lý user và role: chỉ admin. Đây là đường HỢP LỆ DUY NHẤT để đổi role (docs/authz.md §16.3). */
export function AdminUsers() {
  const { state } = useAuth();
  const myId = state.status === "authenticated" ? state.user.id : null;
  const [users, setUsers] = useState<AdminUser[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listUsers()
      .then(setUsers)
      .catch((err) => setError(errorMessage(err, "Không tải được danh sách người dùng.")));
  }, []);

  async function onUnlock(user: AdminUser) {
    if (!window.confirm(`Mở khóa tài khoản ${user.username}?`)) return;
    setError(null);
    try {
      const updated = await unlockUser(user.id);
      setUsers((prev) => prev!.map((u) => (u.id === user.id ? updated : u)));
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function onChange(user: AdminUser, role: Role) {
    if (!window.confirm(`Đổi role của ${user.username} thành "${formatRole(role)}"?`)) return;
    setError(null);
    try {
      const updated = await changeRole(user.id, role);
      setUsers((prev) => prev!.map((u) => (u.id === user.id ? { ...updated, locked: u.locked, lock: u.lock } : u)));
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <>
      <h1>Người dùng</h1>
      {error && <p className="error">{error}</p>}
      {!users ? (
        !error && <p className="muted">Đang tải…</p>
      ) : (
        <table className="card-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Tên đăng nhập</th>
              <th>Họ tên</th>
              <th>Email</th>
              <th>Role</th>
              <th>Trạng thái</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.id}</td>
                <td>{u.username}</td>
                <td>{u.full_name}</td>
                <td>{u.email}</td>
                <td>
                  {/* Backend cấm tự đổi role của mình (409); khóa luôn ở giao diện. */}
                  <select
                    value={u.role}
                    disabled={u.id === myId}
                    onChange={(e) => onChange(u, e.target.value as Role)}
                    aria-label={`Role của ${u.username}`}
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {formatRole(r)}
                      </option>
                    ))}
                  </select>
                </td>
                <td>
                  {u.locked ? (
                    <>
                      <span className="error">Đang bị khóa</span>{" "}
                      <button type="button" onClick={() => onUnlock(u)}>
                        Mở khóa
                      </button>
                      {u.lock && <LockDetail lock={u.lock} />}
                    </>
                  ) : (
                    <span className="muted">Hoạt động</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
