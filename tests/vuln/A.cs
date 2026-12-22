using System.Data.SqlClient;
public class HomeController : Controller {
    [HttpGet("find")]
    public IActionResult Find(string name, int n) {
        var cmd = new SqlCommand($"SELECT * FROM U WHERE N='{name}'", conn); // EXPECT CWE-89
        cmd.CommandText = "SELECT * FROM U WHERE N='" + name + "'"; // EXPECT CWE-89
        Process.Start("cmd.exe", "/c dir " + name); // EXPECT CWE-78
        var t = System.IO.File.ReadAllText("/data/" + name); // EXPECT CWE-22
        var f = new BinaryFormatter(); // EXPECT CWE-502
        var h = MD5.Create(); // EXPECT CWE-328
        return Redirect(name); // EXPECT CWE-601
    }
}
