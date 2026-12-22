<?php
$id = (int) intval($_GET['id']);
$db->query("SELECT * FROM t WHERE id=" . $id);
$st = $db->prepare("SELECT * FROM t WHERE n=?");
$st->execute([$_GET['n']]);
echo htmlspecialchars($_GET['n'], ENT_QUOTES);
$pages = ['a' => 'a.php'];
include $pages[$_GET['p']];
system('ls ' . escapeshellarg($_GET['d']));
echo "it's fine"; // eval($x)
$password = $_ENV['PW'];
$password = "your-password-here";
