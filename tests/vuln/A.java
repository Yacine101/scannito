import java.sql.*;
public class A extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        String id = req.getParameter("id");
        String sql = "SELECT * FROM t WHERE id=" + id;
        stmt.executeQuery(sql); // EXPECT CWE-89
        Runtime.getRuntime().exec("ping " + id); // EXPECT CWE-78
        res.getWriter().println("<b>" + id + "</b>"); // EXPECT CWE-79
        File f = new File("/data/" + id); // EXPECT CWE-22
        Object o = new ObjectInputStream(req.getInputStream()).readObject(); // EXPECT CWE-502
        MessageDigest m = MessageDigest.getInstance("MD5"); // EXPECT CWE-328
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); // EXPECT CWE-327
        ctx.lookup(id); // EXPECT CWE-74
    }
    @GetMapping("/x")
    public String x(@RequestParam("u") String u) {
        return rest.getForObject(u, String.class); // EXPECT CWE-918
    }
}
