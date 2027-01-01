package io.github.prajwaljadhav01.purgeline.flink;

import io.github.prajwaljadhav01.purgeline.FieldCipher;
import org.apache.flink.table.functions.FunctionContext;
import org.apache.flink.table.functions.ScalarFunction;

/**
 * {@code PL_TOKEN(value, principal_id, purpose_id, column_name)}: a stable token for join and
 * GROUP BY columns. NULL without active consent. Meaningless once the key is shredded.
 */
public class PlToken extends ScalarFunction {

    private transient FieldCipher cipher;

    @Override
    public void open(FunctionContext context) {
        cipher = PurgelineUdfSupport.cipher(context);
    }

    public String eval(String value, String principalId, String purposeId, String column) {
        if (value == null || principalId == null || purposeId == null || column == null) {
            return null;
        }
        return cipher.token(principalId, purposeId, column, value).orElse(null);
    }
}
