package io.github.prajwaljadhav01.purgeline.flink;

import io.github.prajwaljadhav01.purgeline.FieldCipher;
import io.github.prajwaljadhav01.purgeline.PurgelineException;
import org.apache.flink.table.functions.FunctionContext;
import org.apache.flink.table.functions.ScalarFunction;

/**
 * {@code PL_DECRYPT(value, column_name)}: the plaintext, or NULL if the person's key was shredded
 * (their data is erased) or the value was tampered with. Only grant this function to jobs that
 * genuinely need plaintext.
 */
public class PlDecrypt extends ScalarFunction {

    private transient FieldCipher cipher;

    @Override
    public void open(FunctionContext context) {
        cipher = PurgelineUdfSupport.cipher(context);
    }

    public String eval(String value, String column) {
        if (value == null || column == null) {
            return null;
        }
        try {
            return cipher.decrypt(column, value).orElse(null);
        } catch (PurgelineException tampered) {
            return null;
        }
    }
}
