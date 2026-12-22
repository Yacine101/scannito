Public Class P
    Sub Page_Load(ByVal s As Object)
        Dim id As String = Request.QueryString("id")
        Dim cmd As New SqlCommand("SELECT * FROM t WHERE id=" & id, conn) ' EXPECT CWE-89
        Response.Write("<p>" & id) ' EXPECT CWE-79
    End Sub
End Class
