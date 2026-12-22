public class S {
    [HttpGet]
    public IActionResult G(string name, int id) {
        var c = new SqlCommand("SELECT * FROM U WHERE N=@n", conn);
        c.Parameters.AddWithValue("@n", name);
        var d = new SqlCommand("SELECT * FROM U WHERE id=" + id.ToString().Length, conn);
        var h = SHA256.Create();
        var p = @"C:\temp\"; // system
        return Content(HtmlEncoder.Default.Encode(name));
    }
}
