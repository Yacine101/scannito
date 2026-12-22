<html><body title='it'>
<p><?= $_GET['name'] ?></p> <!-- EXPECT CWE-79 -->
<?php
$id = $_GET['id'];
$r = mysqli_query($db, "SELECT * FROM u WHERE id=$id"); // EXPECT CWE-89
echo "Hello " . $id; // EXPECT CWE-79
system("ping " . $_POST['host']); // EXPECT CWE-78
$out = `ls $id`; // EXPECT CWE-78
include($_GET['page'] . '.php'); // EXPECT CWE-98
$o = unserialize($_COOKIE['o']); // EXPECT CWE-502
eval($code); // EXPECT CWE-95
$h = md5($pw); // EXPECT CWE-328
header("Location: " . $_GET['to']); // EXPECT CWE-601
$sql = <<<SQL
SELECT * FROM t WHERE a = '{$_GET['a']}'
SQL;
$db->query($sql); // EXPECT CWE-89
$password = "hunter2-9Xk!"; // EXPECT CWE-798
