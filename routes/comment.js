const express = require('express');
const router = express.Router();
const mongoose = require('mongoose');
const { authenticateToken, requirePermission } = require('../middleware/auth');

const Article = mongoose.model('Articles');

// POST: Agregar comentario (Requiere permiso articles.comment - USER+)
router.post('/', authenticateToken, requirePermission('articles.comment'), async (req, res) => {
    try {
        const { id, comment, author } = req.body;

        // Validar campos requeridos
        if (!id || !comment || !author) {
            return res.status(400).json({
                status_code: 400,
                status_message: 'Bad Request',
                data: { message: 'Article ID, comment and author are required' }
            });
        }

        // Verificar que el artículo existe
        const article = await Article.findById(id);
        if (!article) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Article not found' }
            });
        }

        // Agregar comentario
        const result = await Article.updateOne(
            { _id: id },
            { 
                $push: { 
                    comments: { 
                        comment: comment.trim(),
                        author: author.trim(),
                        createdAt: new Date()
                    }
                }
            }
        );

        if (result.modifiedCount === 0) {
            return res.status(500).json({
                status_code: 500,
                status_message: 'Internal Server Error',
                data: { message: 'Failed to add comment' }
            });
        }

        const salida = {
            status_code: 201,
            status_message: 'Created',
            data: { 
                message: 'Comment added successfully',
                articleId: id,
                commentBy: author
            }
        };
        
        res.set('Content-Type', 'application/json').status(201).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// GET: Obtener comentarios de un artículo
router.get('/:articleId', async (req, res) => {
    try {
        const article = await Article.findById(req.params.articleId).select('title comments');
        
        if (!article) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Article not found' }
            });
        }

        const salida = {
            status_code: 200,
            status_message: 'Ok',
            data: {
                articleTitle: article.title,
                commentsCount: article.comments.length,
                comments: article.comments || []
            }
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

module.exports = router;