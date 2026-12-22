public class A {
    static final String Q = "SELECT * FROM t WHERE id=?";
    void f(HttpServletRequest req) throws Exception {
        PreparedStatement p = conn.prepareStatement(Q);
        p.setString(1, req.getParameter("id"));
        int id = Integer.parseInt(req.getParameter("id"));
        st.executeQuery("SELECT * FROM t WHERE id=" + id);
        out.println(Encode.forHtml(req.getParameter("n")));
        MessageDigest.getInstance("SHA-256");
        executor.execute(task);
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}
