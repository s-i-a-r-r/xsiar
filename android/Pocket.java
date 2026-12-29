package net.xsiar.pocket;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.widget.*;
import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

public final class Pocket extends Activity {
    private static final int BG=0xff0a1825, PANEL=0xff183347, MINT=0xff69eed0, INK=0xffecf6ff, MUTED=0xffaecadd;
    private final ExecutorService pool = Executors.newSingleThreadExecutor();
    private final List<View> controls = new ArrayList<>();
    private LinearLayout column;
    private TextView status, guide;
    private EditText password, again;
    private Button pickKit, pickFile, action;
    private String mode;
    private Uri file, kit;
    private Worker worker;
    private byte[] pending;
    private boolean busy;
    private boolean foreground; 

    private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    private <T extends View> T add(T v, int margin) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1,-2);
        p.topMargin=dp(margin);
        column.addView(v,p);
        return v;
    }
    private TextView text(String s, int size, int color, int margin) {
        TextView v=add(new TextView(this),margin);
        v.setText(s);
        v.setTextSize(size);
        v.setTextColor(color);
        v.setLineSpacing(dp(2),1);
        return v;
    }
    private Button button(String title, boolean primary, Runnable handler) {
        Button b=add(new Button(this),10);
        b.setText(title);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setMinHeight(dp(52));
        b.setTextColor(primary ? BG : INK);
        GradientDrawable d=new GradientDrawable();
        d.setColor(primary ? MINT : PANEL);
        d.setCornerRadius(dp(14));
        b.setBackground(d);
        b.setOnClickListener(v -> { if (!busy) handler.run(); });
        controls.add(b);
        return b;
    }
    private EditText field(String hint) {
        EditText v=add(new EditText(this),10);
        v.setHint(hint);
        v.setHintTextColor(MUTED);
        v.setTextColor(INK);
        v.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD |
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        v.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        v.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        v.setSaveEnabled(false);
        v.setMinHeight(dp(52));
        controls.add(v);
        return v;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        worker=new Worker(getApplicationInfo().nativeLibraryDir);
        ScrollView sheet=new ScrollView(this);
        sheet.setBackgroundColor(BG);
        sheet.setFitsSystemWindows(true);
        column=new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(dp(23),dp(24),dp(23),dp(40));
        sheet.addView(column);
        setContentView(sheet);
        text("X S I A R    /    P O C K E T",13,MINT,0).setTypeface(Typeface.DEFAULT_BOLD);
        text("File vault",34,INK,7).setTypeface(Typeface.DEFAULT_BOLD);
        text("Two recipient keys  +  one signer\nOne passphrase unlocks the whole kit.",15,MUTED,4);
        LinearLayout tabs=add(new LinearLayout(this),18);
        RadioGroup group=new RadioGroup(this);
        group.setOrientation(LinearLayout.HORIZONTAL);
        tabs.addView(group,new LinearLayout.LayoutParams(-1,-2));
        for (String name : new String[]{"New kit","Encrypt","Decrypt"}) {
            RadioButton b=new RadioButton(this);
            b.setId(View.generateViewId());
            b.setText(name);
            b.setTextColor(INK);
            b.setTextSize(14);
            b.setMinHeight(dp(48));
            group.addView(b,new RadioGroup.LayoutParams(-2,-2,1));
            controls.add(b);
        }
        guide=text("",16,MUTED,10);
        pickKit=button("",false,()->pick(1));
        pickFile=button("",false,()->pick(2));
        password=field("Passphrase");
        again=field("Repeat passphrase");
        action=button("",true,this::execute);
        status=text("",16,MINT,16);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        button("Run offline check",false,this::check);
        text("Choose local storage. Cloud providers can sync selected files. Decrypted copies are ordinary files.",14,MUTED,16);
        group.setOnCheckedChangeListener((g,id)->select(new String[]{"create","seal","open"}[g.indexOfChild(g.findViewById(id))]));
        group.check(group.getChildAt(0).getId());
    }

    private void clear() {
        password.getText().clear();
        again.getText().clear();
    }
    private void select(String name) {
        mode=name;
        clear();
        kit=file=null;
        status.setText("");
        boolean setup=name.equals("create"), encrypt=name.equals("seal");
        pickKit.setVisibility(setup ? View.GONE : View.VISIBLE);
        pickFile.setVisibility(setup ? View.GONE : View.VISIBLE);
        again.setVisibility(setup ? View.VISIBLE : View.GONE);
        guide.setText(setup ? "Create a private key kit. Use at least 15 random characters. Keep a separate backup. Lost keys or passwords cannot be recovered." :
                encrypt ? "Choose your kit and a file up to 4 MiB. Keep the original until you verify a restored copy." :
                "Choose the original kit and a signed Pocket packet. Only verified data can be saved.");
        pickKit.setText("1    Choose key kit");
        pickFile.setText(encrypt ? "2    Choose original file" : "2    Choose encrypted file");
        action.setText(setup ? "Create key kit" : encrypt ? "Encrypt and save" : "Decrypt and save");
    }
    private void pick(int code) {
        clear();
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        i.putExtra(Intent.EXTRA_LOCAL_ONLY,true);
        try { startActivityForResult(i,code); }
        catch (RuntimeException e) { status.setText("Local document picker unavailable."); }
    }
    private void lock(boolean active, String note) {
        busy=active;
        for (View v:controls) { v.setEnabled(!active); v.setAlpha(active ? 0.6f : 1f); }
        status.setText(note);
    }
    private void check() {
        clear();
        lock(true,"Checking the local worker…");
        pool.execute(()->{
            try {
                worker.check();
                runOnUiThread(()->lock(false,"Offline check passed. Key creation, round trip and tamper rejection succeeded."));
            } catch(Exception e) { runOnUiThread(()->lock(false,"Offline check failed.")); }
        });
    }
    private byte[] read(Uri uri, int limit) throws IOException {
        return Worker.bounded(getContentResolver().openInputStream(uri),limit);
    }
    private byte[] encoded(EditText field) throws Exception {
        ByteBuffer buf=StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(field.getText()));
        byte[] out=new byte[buf.remaining()];
        buf.get(out);
        if(buf.hasArray()) Worker.wipe(buf.array());
        return out;
    }
    private void execute() {
        boolean setup=mode.equals("create");
        if (!setup && (file==null || kit==null || kit.equals(file))) {
            status.setText("Choose two different documents first."); return;
        }
        byte[] pass=null, confirm=null;
        try {
            pass=encoded(password);
            if (setup) confirm=encoded(again);
            if (pass.length==0 || pass.length>4096 || (setup && !Arrays.equals(pass,confirm))) throw new IOException();
        } catch (Exception e) {
            Worker.wipe(pass);
            status.setText("Check the passphrase and confirmation."); return;
        } finally { clear(); Worker.wipe(confirm); }
        final byte[] secret=pass;
        lock(true,"Working locally…");
        pool.execute(()->{
            byte[] keys=null, source=null;
            try {
                keys=setup ? new byte[0] : read(kit,Worker.KIT);
                source=setup ? new byte[0] : read(file,mode.equals("seal") ? Worker.FILE : Worker.PACKET);
                byte[] result=worker.run(mode,secret,keys,source);
                runOnUiThread(()->destination(result));
            } catch(Exception e) {
                runOnUiThread(()->lock(false, setup ? "Use at least 15 characters and try again." :
                    "Could not process. Check the kit, passphrase, file type and size."));
            } finally { Worker.wipe(keys); Worker.wipe(source); Worker.wipe(secret); }
        });
    }
    private void destination(byte[] bytes) {
        if(!foreground || isFinishing() || isDestroyed()) { Worker.wipe(bytes); discard(); return; }
        pending=bytes;
        Intent save=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream").putExtra(Intent.EXTRA_LOCAL_ONLY,true)
            .putExtra(Intent.EXTRA_TITLE, mode.equals("create") ? "private.xkit" :
                mode.equals("seal") ? "sealed.xs" : "restored.bin");
        try { startActivityForResult(save,3); }
        catch(RuntimeException e) { discard(); }
    }
    private void discard() {
        Worker.wipe(pending); pending=null;
        lock(false,"Save cancelled. Run the operation again to retry.");
    }
    @Override protected void onActivityResult(int code,int result,Intent intent) {
        super.onActivityResult(code,result,intent);
        Uri uri=result==RESULT_OK && intent!=null ? intent.getData() : null;
        if(uri==null || !"content".equals(uri.getScheme())) {
            if(code==3) discard();
            return;
        }
        if(code==1) { kit=uri; pickKit.setText("✓    Key kit selected"); }
        if(code==2) { file=uri; pickFile.setText("✓    File selected"); }
        if(code!=3) return;
        if(pending==null || uri.equals(kit) || uri.equals(file)) { discard(); return; }
        byte[] out=pending;
        pending=null;
        pool.execute(()->{
            byte[] verify=null;
            try {
                try(OutputStream stream=getContentResolver().openOutputStream(uri,"wt")) {
                    if(stream==null) throw new IOException();
                    stream.write(out);
                }
                verify=read(uri,out.length);
                if(!Arrays.equals(out,verify)) throw new IOException();
                runOnUiThread(()->lock(false,"Saved and verified. Keep your kit and passphrase separate."));
            } catch(Exception e) {
                runOnUiThread(()->lock(false,"Save incomplete or unreadable. Check storage and remove any partial copy."));
            } finally { Worker.wipe(verify); Worker.wipe(out); }
        });
    }
    @Override protected void onStart() { super.onStart(); foreground=true; }
    @Override protected void onStop() { foreground=false; clear(); super.onStop(); }
    @Override protected void onDestroy() {
        Worker.wipe(pending); pending=null;
        pool.shutdown();
        super.onDestroy();
    }
}
