#ifndef AUTH_H
#define AUTH_H
/* 管理画面のパスワード照合。戻り値: 1 = 許可 / 0 = 拒否 */
int check_admin(const char *stored_pass, const char *input);
#endif
