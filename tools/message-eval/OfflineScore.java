import app.vigil.security.ml.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.List;

// Test classpath only. No Android context, provider, mailbox, link fetch or remote AI.
public class OfflineScore {
    public static void main(String[] args) throws Exception {
        FreshMessagesTest.load();
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = input.readLine()) != null) {
            var row = line.split("\t", 3);
            if (row.length != 3 || !row[0].matches("[0-9]+")) throw new IllegalArgumentException();
            boolean email = row[1].equals("email");
            TextVerdict result = ScamAnalyzer.INSTANCE.analyze(null, row[2], null, List.of(),
                    false, null, email ? row[2] : null, MessageModel.SCAM, !email, false, "", false);
            System.out.println(row[0] + "\t" + (result.isScam() ? 1 : 0) + "\t" + result.getSeverity().name());
        }
    }
}
