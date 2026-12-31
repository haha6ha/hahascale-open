package link.haha.p2p;

import com.android.tools.r8.DiagnosticsHandler;
import com.android.tools.r8.diagnostic.DefinitionContext;
import com.android.tools.r8.tracereferences.TraceReferences;
import com.android.tools.r8.tracereferences.TraceReferencesCommand;
import com.android.tools.r8.tracereferences.TraceReferencesConsumer;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import javax.xml.stream.*;

// Host-only. Trace the final signed APK, including D8's generated classes.
// The SDK's API database omits inherited members, so look in parents as well.
public final class ApiLevelTest implements TraceReferencesConsumer {
    private final Map<String,Integer> levels=new HashMap<>();
    private final Map<String,List<String>> parents=new HashMap<>();
    private final Set<String> checked=new TreeSet<>(), newer=new TreeSet<>(), errors=new TreeSet<>();

    private ApiLevelTest(Path database) throws Exception {
        XMLInputFactory factory=XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD,false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES,false);
        try (InputStream file=Files.newInputStream(database)) {
            XMLStreamReader xml=factory.createXMLStreamReader(file);
            String owner="";
            while (xml.hasNext()) {
                if (xml.next()!=XMLStreamConstants.START_ELEMENT) continue;
                String name=xml.getAttributeValue(null,"name");
                String since=xml.getAttributeValue(null,"since");
                switch (xml.getLocalName()) {
                    case "class":
                        owner=name;
                        levels.put(owner,since==null?1:Integer.parseInt(since));
                        break;
                    case "extends": case "implements":
                        parents.computeIfAbsent(owner,k->new ArrayList<>()).add(name);
                        break;
                    case "method": case "field":
                        levels.put(owner+"#"+name,since==null?levels.get(owner):Integer.parseInt(since));
                        break;
                }
            }
            xml.close();
        }
    }

    private int required(String owner,String suffix) {
        Integer found=levels.get(owner+suffix);
        if (found!=null) return found;
        if (suffix.isEmpty() || suffix.startsWith("#<init>")) return Integer.MAX_VALUE;
        int min=Integer.MAX_VALUE;
        for (String parent:parents.getOrDefault(owner,List.of()))
            min=Math.min(min,required(parent,suffix));
        return min;
    }

    private void verify(TracedReference<?,?> ref,String owner,String suffix) {
        DefinitionContext ctx=ref.getReferencedFromContext();
        String caller=(ctx.isMethodContext()?ctx.asMethodContext().getMethodReference().getHolderClass():
            ctx.isFieldContext()?ctx.asFieldContext().getFieldReference().getHolderClass():
            ctx.asClassContext().getClassReference()).getBinaryName();
        String target=owner+suffix;
        int min=Math.max(required(owner,""),required(owner,suffix));
        // Only these isolated classes are reached behind SDK_INT checks.
        int allowed=caller.equals("link/haha/p2p/Ui$Api24")?24:
            caller.equals("link/haha/p2p/SessionVault$Api23")?23:
            caller.equals("link/haha/p2p/MeshHome$Api23")?23:
            caller.equals("link/haha/p2p/MeshVpn$Api26")?26:
            caller.equals("link/haha/p2p/Shell$Api33")?33:
            caller.equals("link/haha/p2p/Shell$Api30")?30:21;
        checked.add(target);
        if (ref.isMissingDefinition() || min==Integer.MAX_VALUE)
            errors.add(caller+" -> "+target+" could not be resolved");
        else if (min>allowed)
            errors.add(caller+" -> "+target+" needs API "+min+", allowed "+allowed);
        else if (min>21) newer.add(target);
    }
    @Override public void acceptType(TracedClass t,DiagnosticsHandler handler) {
        verify(t,t.getReference().getBinaryName(),"");
    }
    @Override public void acceptField(TracedField f,DiagnosticsHandler handler) {
        var field=f.getReference();
        verify(f,field.getHolderClass().getBinaryName(),"#"+field.getFieldName());
    }
    @Override public void acceptMethod(TracedMethod m,DiagnosticsHandler handler) {
        var method=m.getReference();
        // VM class initialization has no callable SDK member in api-versions.xml.
        // Still validate the referenced class and any missing definition.
        if ("<clinit>".equals(method.getMethodName())) {
            verify(m,method.getHolderClass().getBinaryName(),"");
            return;
        }
        verify(m,method.getHolderClass().getBinaryName(),"#"+method.getMethodName()+method.getMethodDescriptor());
    }
    public static void main(String[] args) throws Exception {
        ApiLevelTest test=new ApiLevelTest(Path.of(args[0]));
        TraceReferences.run(TraceReferencesCommand.builder().addTargetFiles(Path.of(args[1]))
            .addLibraryFiles(Path.of(args[2])).addSourceFiles(Path.of(args[3])).setConsumer(test).build());
        if (!test.errors.isEmpty()) throw new AssertionError(String.join("\n",test.errors));
        if (test.checked.size()<20 || test.required("java/time/Instant","")!=26)
            throw new AssertionError("Missing APK or API database");
        System.out.println("API 21 DEX check passed: "+test.checked.size()+" distinct SDK references, "+
            test.newer.size()+" newer references in version-specific classes.");
    }
}
