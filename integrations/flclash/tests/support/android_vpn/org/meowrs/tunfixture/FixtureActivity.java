package org.meowrs.tunfixture;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.ResultReceiver;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class FixtureActivity extends Activity {
    private static final int PREPARE_VPN = 20;
    private Button run;
    private TextView result;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(32, insets.getSystemWindowInsetTop() + 32, 32,
                insets.getSystemWindowInsetBottom() + 32);
            return insets;
        });
        run = new Button(this);
        run.setText("Run Android VPN checks");
        result = new TextView(this);
        layout.addView(run);
        layout.addView(result);
        setContentView(layout);
        run.setOnClickListener(view -> {
            result.setText("");
            Intent consent = VpnService.prepare(this);
            if (consent == null) {
                runChecks();
            } else {
                startActivityForResult(consent, PREPARE_VPN);
            }
        });
    }

    @Override
    protected void onActivityResult(int request, int status, Intent data) {
        super.onActivityResult(request, status, data);
        if (request == PREPARE_VPN) {
            if (status == RESULT_OK) {
                runChecks();
            } else {
                result.setText("VPN authorization declined");
                Log.i(FixtureVpnService.TAG, "VPN authorization declined");
            }
        }
    }

    private void runChecks() {
        run.setEnabled(false);
        ResultReceiver receiver = new ResultReceiver(new Handler(getMainLooper())) {
            @Override
            protected void onReceiveResult(int status, Bundle data) {
                result.append(data.getString("message", "") + "\n");
                if (status != 0) {
                    run.setEnabled(true);
                }
            }
        };
        startService(new Intent(this, FixtureVpnService.class).putExtra("receiver", receiver));
    }
}
