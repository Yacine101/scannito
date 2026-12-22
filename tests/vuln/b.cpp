#include <iostream>
#include <string>
#include <openssl/md5.h>
void q(sqlite3 *db, const std::string &name) {
    std::string sql = "SELECT * FROM u WHERE n='" + name + "'";
    sqlite3_exec(db, sql.c_str(), 0, 0, 0); // EXPECT CWE-89
}
int main() {
    std::string cmd;
    std::getline(std::cin, cmd);
    std::system(cmd.c_str()); // EXPECT CWE-78
    MD5(d, n, out); // EXPECT CWE-328
    const char *raw = R"x(system(cmd); gets(a);)x";
}
