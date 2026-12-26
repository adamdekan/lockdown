using System; using System.IO; using System.Linq; using System.Text.Json; using Kusto.Language; using Kusto.Language.Symbols;
var doc = JsonDocument.Parse(File.ReadAllText(args[0])); var res = doc.RootElement.GetProperty("resources").EnumerateArray().ToList();
var cols = res[0].GetProperty("properties").GetProperty("schema").GetProperty("columns").EnumerateArray().Select(c => new ColumnSymbol(c.GetProperty("name").GetString(), ScalarTypes.GetSymbol(c.GetProperty("type").GetString()))).ToArray();
var g = GlobalState.Default.WithDatabase(new DatabaseSymbol("db", new TableSymbol("Lockdown_CL", cols)));
int bad = 0, n = 0;
foreach (var r in res.Skip(2)) { var p = r.GetProperty("properties"); var code = KustoCode.ParseAndAnalyze(p.GetProperty("query").GetString(), g); n++;
  foreach (var d in code.GetDiagnostics()) { bad++; Console.WriteLine($"{p.GetProperty("displayName").GetString()}: {d.Severity} {d.Message} at {d.Start}"); }
  var outc = ((TableSymbol)code.ResultType).Columns.Select(c => c.Name).ToList(); var want = p.GetProperty("entityMappings")[0].GetProperty("fieldMappings")[0].GetProperty("columnName").GetString();
  if (!outc.Contains(want)) { bad++; Console.WriteLine($"{p.GetProperty("displayName").GetString()}: no column {want} in {string.Join(",", outc)}"); } }
Console.WriteLine($"{n} queries, {bad} problems"); return bad;
