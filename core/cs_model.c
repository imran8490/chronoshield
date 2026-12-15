#include "cs_model.h"
#include "cs_model_data.h"
#include <stdio.h>
#include <string.h>

double cs_model_score(const cs_model_t *m, const double *x, int *top_feat)
{
    static const int lo[2] = { 0, 4 }, hi[2] = { 4, 8 };
    double d[CS_NFEAT], best = -1.0;
    int g, i, j, best_i = 0;
    for (i = 0; i < CS_NFEAT; i++) d[i] = x[i] - m->mean[i];
    for (g = 0; g < 2; g++) {
        double q = 0.0, topc = -1e300, s;
        int ti = lo[g];
        for (i = lo[g]; i < hi[g]; i++) {
            double pd = 0.0, cc;
            for (j = lo[g]; j < hi[g]; j++) pd += m->prec[i][j] * d[j];
            cc = d[i] * pd;
            q += cc;
            if (cc > topc) { topc = cc; ti = i; }
        }
        s = q / (double)(hi[g] - lo[g]) / m->scale[g];
        if (s > best) { best = s; best_i = ti; }
    }
    if (top_feat) *top_feat = best_i;
    return best;
}

const cs_model_t *cs_model_builtin(void)
{
#if CS_MODEL_PRESENT
    return &cs_model_builtin_data;
#else
    return NULL;
#endif
}

int cs_model_load_file(const char *path, cs_model_t *out)
{
    FILE *f = fopen(path, "r");
    char tag[32];
    int dim = 0, i, j;
    if (!f) return -1;
    memset(out, 0, sizeof *out);
    if (fscanf(f, "%31s", tag) != 1 || strcmp(tag, "CSMODEL1") != 0) goto bad;
    if (fscanf(f, "%31s %d", tag, &dim) != 2 || strcmp(tag, "dim") != 0 || dim != CS_NFEAT) goto bad;
    out->dim = dim;
    if (fscanf(f, "%31s", tag) != 1 || strcmp(tag, "mean") != 0) goto bad;
    for (i = 0; i < dim; i++) if (fscanf(f, "%lf", &out->mean[i]) != 1) goto bad;
    if (fscanf(f, "%31s", tag) != 1 || strcmp(tag, "prec") != 0) goto bad;
    for (i = 0; i < dim; i++)
        for (j = 0; j < dim; j++)
            if (fscanf(f, "%lf", &out->prec[i][j]) != 1) goto bad;
    if (fscanf(f, "%31s %lf %lf", tag, &out->scale[0], &out->scale[1]) != 3 || strcmp(tag, "scale") != 0) goto bad;
    if (fscanf(f, "%31s %lf", tag, &out->flag_thr) != 2 || strcmp(tag, "flag_thr") != 0) goto bad;
    if (fscanf(f, "%31s %lf", tag, &out->reject_thr) != 2 || strcmp(tag, "reject_thr") != 0) goto bad;
    fclose(f);
    return 0;
bad:
    fclose(f);
    return -2;
}
