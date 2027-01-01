import { Router, Request, Response } from 'express';
import {
  type ApiResponse,
  type ApiErrorResponse,
  type Incident,
  type IncidentStatus,
  IncidentUpdateSchema,
} from '@veltrix/shared';
import { authenticate, requireBearerAuth } from '../middleware/auth.js';
import { enforceTenantIsolation } from '../middleware/tenant.js';
import { requireRole } from '../middleware/rbac.js';
import type { StorageInterface } from '../storage/storage-interface.js';
import { getStorage } from '../storage/index.js';

export function createIncidentsRouter(storage?: StorageInterface): Router {
  const router = Router();
  const store = storage || getStorage();

  router.use(requireBearerAuth);
  router.use(authenticate);
  router.use(enforceTenantIsolation);

  /**
   * GET /api/v1/incidents
   * Lists correlated security incidents for the tenant.
   */
  router.get('/', async (req: Request, res: Response) => {
    try {
      const orgId = req.tenantOrgId!;
      const status = req.query.status as IncidentStatus | undefined;
      const siteId = req.query.siteId as string | undefined;
      const rawLimit = req.query.limit !== undefined ? String(req.query.limit) : '50';
      const parsedLimit = Number.parseInt(rawLimit, 10);
      if (!/^\d+$/.test(rawLimit) || parsedLimit < 1 || parsedLimit > 200) {
        res.status(400).json({
          success: false,
          error: {
            code: 'INVALID_QUERY_PARAMETERS',
            message: 'limit must be an integer between 1 and 200',
          },
        });
        return;
      }
      const limit = parsedLimit;
      const cursor = typeof req.query.cursor === 'string' && req.query.cursor.trim()
        ? req.query.cursor.trim()
        : undefined;

      const result = await store.getIncidents(orgId, {
        status,
        siteId,
        limit,
        cursor,
      });

      const response: ApiResponse<{
        items: Incident[];
        nextCursor?: string;
        total: number;
      }> = {
        success: true,
        data: {
          items: result.items,
          nextCursor: result.nextCursor,
          total: result.items.length,
        },
        meta: {
          timestamp: new Date().toISOString(),
          cursor: result.nextCursor,
          hasMore: !!result.nextCursor,
          total: result.items.length,
        },
      };

      res.status(200).json(response);
    } catch (err: unknown) {
      console.error('[VELTRIX] Query incidents error:', err);
      const errorResponse: ApiErrorResponse = {
        success: false,
        error: {
          code: 'STORAGE_QUERY_ERROR',
          message: 'Failed to query incidents',
        },
      };
      res.status(500).json(errorResponse);
    }
  });

  /**
   * GET /api/v1/incidents/:incidentId
   * Retrieves an incident by its unique ID.
   */
  router.get('/:incidentId', async (req: Request, res: Response) => {
    try {
      const orgId = req.tenantOrgId!;
      const incidentId = String(req.params.incidentId || '');

      const incident = await store.getIncidentById(orgId, incidentId);
      if (!incident || incident.orgId !== orgId) {
        const errorResponse: ApiErrorResponse = {
          success: false,
          error: {
            code: 'NOT_FOUND',
            message: `Incident '${incidentId}' not found`,
          },
        };
        res.status(404).json(errorResponse);
        return;
      }

      const response: ApiResponse<Incident> = {
        success: true,
        data: incident,
        meta: {
          timestamp: new Date().toISOString(),
        },
      };

      res.status(200).json(response);
    } catch (err: unknown) {
      console.error(`[VELTRIX] Error fetching incident ${req.params.incidentId}:`, err);
      const errorResponse: ApiErrorResponse = {
        success: false,
        error: {
          code: 'STORAGE_RETRIEVAL_ERROR',
          message: 'Failed to retrieve incident',
        },
      };
      res.status(500).json(errorResponse);
    }
  });

  /**
   * PATCH /api/v1/incidents/:incidentId
   * Updates an incident status, assignment, or notes.
   */
  router.patch(
    '/:incidentId',
    requireRole('SECURITY_ANALYST', 'ORG_ADMIN', 'SUPER_ADMIN'),
    async (req: Request, res: Response) => {
      try {
        const orgId = req.tenantOrgId!;
        const incidentId = String(req.params.incidentId || '');
        const parseResult = IncidentUpdateSchema.safeParse(req.body || {});
        if (!parseResult.success) {
          const errorResponse: ApiErrorResponse = {
            success: false,
            error: {
              code: 'VALIDATION_FAILED',
              message: 'Invalid incident update parameters',
              details: parseResult.error.errors.map((e) => ({
                field: e.path.join('.'),
                message: e.message,
              })),
            },
          };
          res.status(400).json(errorResponse);
          return;
        }

        const { status, assignedTo, note } = parseResult.data;

        const incident = await store.getIncidentById(orgId, incidentId);
        if (!incident || incident.orgId !== orgId) {
          const errorResponse: ApiErrorResponse = {
            success: false,
            error: {
              code: 'NOT_FOUND',
              message: `Incident '${incidentId}' not found`,
            },
          };
          res.status(404).json(errorResponse);
          return;
        }

        // Enforce the documented incident lifecycle. Analysts may re-open a
        // closed incident, but may not skip straight to RESOLVED without triage.
        const allowedTransitions: Record<IncidentStatus, IncidentStatus[]> = {
          NEW: ['INVESTIGATING', 'CONTAINED', 'FALSE_POSITIVE'],
          INVESTIGATING: ['CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'],
          CONTAINED: ['INVESTIGATING', 'RESOLVED'],
          RESOLVED: ['INVESTIGATING'],
          FALSE_POSITIVE: ['INVESTIGATING'],
        };

        if (status && status !== incident.status && !allowedTransitions[incident.status].includes(status)) {
          const errorResponse: ApiErrorResponse = {
            success: false,
            error: {
              code: 'INVALID_STATUS_TRANSITION',
              message: `Cannot transition incident from '${incident.status}' to '${status}'.`,
            },
          };
          res.status(409).json(errorResponse);
          return;
        }

        const updates: Partial<Incident> = {
          updatedAt: new Date().toISOString(),
        };

        if (status) {
          updates.status = status;
        }
        if (assignedTo !== undefined) {
          updates.assignedTo = assignedTo;
        }
        if (note && typeof note === 'string') {
          const newNote = {
            noteId: `${Date.now()}`,
            author: req.user?.username || 'analyst',
            content: note,
            timestamp: new Date().toISOString(),
          };
          updates.notes = [...(incident.notes || []), newNote];
        }

        const updated = await store.updateIncident(orgId, incidentId, updates);

        const response: ApiResponse<Incident | null> = {
          success: true,
          data: updated,
          meta: {
            timestamp: new Date().toISOString(),
          },
        };

        res.status(200).json(response);
      } catch (err: unknown) {
        console.error(`[VELTRIX] Error updating incident ${req.params.incidentId}:`, err);
        const errorResponse: ApiErrorResponse = {
          success: false,
          error: {
            code: 'STORAGE_UPDATE_ERROR',
            message: 'Failed to update incident',
          },
        };
        res.status(500).json(errorResponse);
      }
    }
  );

  return router;
}
