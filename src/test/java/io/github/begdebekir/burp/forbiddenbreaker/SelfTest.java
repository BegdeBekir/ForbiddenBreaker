package io.github.begdebekir.burp.forbiddenbreaker;

import io.github.begdebekir.burp.test.T;

import java.util.HashSet;
import java.util.List;

public class SelfTest {
    public static void main(String[] args) {
        List<Bypasses.Mutation> m = Bypasses.generate("GET", "/admin/panel?id=1");
        System.out.println("  generated " + m.size() + " mutations");
        T.check("more than 60 mutations", m.size() > 60);
        T.check("has ..;/ variant", m.stream().anyMatch(x -> x.path().equals("/admin/panel..;/?id=1")));
        T.check("has %2e variant", m.stream().anyMatch(x -> x.path().equals("/%2e/admin/panel?id=1")));
        T.check("has encoded leaf", m.stream().anyMatch(x -> x.path().equals("/admin/%70anel?id=1")));
        T.check("X-Original-URL requests root", m.stream().anyMatch(x -> x.label().startsWith("X-Original-URL") && x.path().equals("/?id=1")
                && x.headers().get(0)[1].equals("/admin/panel")));
        T.check("does not repeat original method", m.stream().noneMatch(x -> x.kind() == Bypasses.Kind.METHOD && x.label().equals("Method GET")));
        T.check("query kept on every path mutation", m.stream().filter(x -> x.kind() == Bypasses.Kind.PATH).allMatch(x -> x.path().contains("id=1")));
        T.check("paths are unique", m.stream().filter(x -> x.kind() == Bypasses.Kind.PATH).map(Bypasses.Mutation::path).distinct().count()
                == m.stream().filter(x -> x.kind() == Bypasses.Kind.PATH).count());
        T.check("no path mutation equals the original", m.stream().noneMatch(x -> x.kind() == Bypasses.Kind.PATH && x.path().equals("/admin/panel?id=1")));
        T.check("query appended with & when mutation has ?", m.stream().anyMatch(x -> x.path().equals("/admin/panel?&id=1")));
        T.check("root path works", !Bypasses.generate("GET", "/").isEmpty());

        T.eq("403 → 200 is BYPASS", "BYPASS", Bypasses.classify(403, 100, 200, 5000));
        T.eq("403 → 302 is redirect", "redirect", Bypasses.classify(403, 100, 302, 0));
        T.eq("same status/len is same", "same", Bypasses.classify(403, 1000, 403, 1010));
        T.eq("404 is rejected", "rejected", Bypasses.classify(403, 1000, 404, 200));
        T.eq("network error", "error", Bypasses.classify(403, 1000, -1, -1));
        List<String[]> mid = Bypasses.pathVariants("/api/admin/users");
        T.check("mid-path ;/ at the protected segment", mid.stream().anyMatch(x -> x[1].equals("/api;/admin/users")));
        T.check("mid-path upper case of segment 2", mid.stream().anyMatch(x -> x[1].equals("/api/ADMIN/users")));
        T.check("short paths get no mid-path variants", Bypasses.pathVariants("/admin").stream().noneMatch(x -> x[0].startsWith("Mid-path")));
        T.done();
    }
}
